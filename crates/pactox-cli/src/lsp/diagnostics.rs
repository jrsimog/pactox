//! LSP diagnostics computation for `.pactox.toml`, MCP client configs, and lockfiles.

use std::io::Write;

use anyhow::Result;
use pactox_core::{
    ContractSnapshot, Provider, SecurityOptions, Severity, TokenBudget, check_compatibility,
    evaluate_budget, scan_security_with_options,
};
use serde_json::{Value, json};

use crate::config::PactoxConfig;
use crate::lsp::framing::write_lsp_message;
use crate::mcp_config::{McpServerTransport, parse_mcp_config_str_raw};

const SECRET_ENV_FRAGMENTS: &[&str] = &[
    "TOKEN",
    "SECRET",
    "KEY",
    "PASSWORD",
    "PASSWD",
    "AUTHORIZATION",
    "BEARER",
];

/// Computes and publishes diagnostics for an open document URI.
pub(crate) fn publish_diagnostics<W: Write>(writer: &mut W, uri: &str, text: &str) -> Result<()> {
    let diagnostics = compute_diagnostics(uri, text);
    let notif = json!({
        "jsonrpc": "2.0",
        "method": "textDocument/publishDiagnostics",
        "params": {
            "uri": uri,
            "diagnostics": diagnostics
        }
    });
    write_lsp_message(writer, &notif)
}

/// Computes LSP diagnostic objects for a document based on URI and content.
pub(crate) fn compute_diagnostics(uri: &str, text: &str) -> Vec<Value> {
    let lower_uri = uri.to_ascii_lowercase();
    if lower_uri.ends_with(".pactox.toml") || lower_uri.ends_with("pactox.example.toml") {
        return diagnose_pactox_toml(text);
    }
    if lower_uri.ends_with("mcp.json") || lower_uri.ends_with("claude_desktop_config.json") {
        return diagnose_mcp_config(text);
    }
    if lower_uri.ends_with(".json") {
        if let Ok(snap) = serde_json::from_str::<ContractSnapshot>(text) {
            return diagnose_snapshot(&snap, text);
        }
        if text.contains("\"mcpServers\"") || text.contains("\"servers\"") {
            return diagnose_mcp_config(text);
        }
    }
    Vec::new()
}

pub(crate) fn diagnose_pactox_toml(text: &str) -> Vec<Value> {
    match toml::from_str::<PactoxConfig>(text) {
        Ok(_) => Vec::new(),
        Err(err) => {
            let line = err
                .span()
                .map_or(0, |span| byte_offset_to_line(text, span.start));
            vec![make_diagnostic(
                text,
                line,
                1,
                "PACTOX-TOML",
                format!("invalid .pactox.toml: {}", err.message()),
            )]
        }
    }
}

pub(crate) fn diagnose_mcp_config(text: &str) -> Vec<Value> {
    let servers = match parse_mcp_config_str_raw(text) {
        Ok(list) => list,
        Err(err) => {
            return vec![make_diagnostic(
                text,
                0,
                1,
                "PACTOX-MCP-CONFIG",
                format!("invalid MCP config: {err}"),
            )];
        }
    };

    let mut diags = Vec::new();
    for server in servers {
        let pairs: Vec<(&str, &str)> = match &server.transport {
            McpServerTransport::Stdio { env, .. } => {
                env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
            }
            McpServerTransport::Http { headers, .. } => headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect(),
        };

        for (k, v) in pairs {
            let upper = k.to_ascii_uppercase();
            let looks_secret = SECRET_ENV_FRAGMENTS.iter().any(|frag| upper.contains(frag));
            let trimmed = v.trim();
            if looks_secret && !trimmed.is_empty() && !trimmed.contains("${") {
                let line = find_line_for_server_key(text, &server.id, k).unwrap_or(0);
                diags.push(make_diagnostic(
                    text,
                    line,
                    2,
                    "PACTOX-SECRET-LITERAL",
                    format!(
                        "server `{}` sets sensitive key `{k}` to a literal value; prefer `${{ENV_VAR}}` placeholder",
                        server.id
                    ),
                ));
            }
        }
    }
    diags
}

pub(crate) fn diagnose_snapshot(snap: &ContractSnapshot, text: &str) -> Vec<Value> {
    let mut findings = check_compatibility(snap, Provider::default_profiles());
    findings.extend(scan_security_with_options(
        snap,
        &SecurityOptions::default(),
    ));
    let tokens = evaluate_budget(snap, None, &TokenBudget::default());
    findings.extend(tokens.findings);

    findings
        .into_iter()
        .map(|f| {
            let needle = f
                .target
                .split_once(':')
                .map_or(f.target.as_str(), |(_, n)| n);
            let quoted = format!("\"{needle}\"");
            let line = find_line_containing(text, &quoted)
                .or_else(|| find_line_containing(text, needle))
                .unwrap_or(0);
            let severity = match f.severity {
                Severity::Critical | Severity::High => 1,
                Severity::Medium => 2,
                Severity::Low | Severity::Info => 3,
                _ => 2,
            };
            make_diagnostic(
                text,
                line,
                severity,
                &f.rule_id.0,
                format!("[{}] {}", f.target, f.message),
            )
        })
        .collect()
}

fn is_json_key_on_line(line: &str, key: &str) -> bool {
    let needle = format!("\"{key}\"");
    let mut start = 0;
    while let Some(offset) = line[start..].find(&needle) {
        let idx = start + offset;
        let after = &line[idx + needle.len()..];
        if after.trim_start().starts_with(':') {
            return true;
        }
        start = idx + needle.len();
    }
    false
}

fn find_line_for_server_key(text: &str, server_id: &str, key: &str) -> Option<usize> {
    if let Some(start_line) = text.lines().position(|l| is_json_key_on_line(l, server_id))
        && let Some(rel) = text
            .lines()
            .skip(start_line)
            .position(|l| is_json_key_on_line(l, key))
    {
        return Some(start_line + rel);
    }
    let server_needle = format!("\"{server_id}\"");
    let key_needle = format!("\"{key}\"");
    if let Some(start_line) = find_line_containing(text, &server_needle)
        && let Some(rel) = text
            .lines()
            .skip(start_line)
            .position(|l| l.contains(&key_needle))
    {
        return Some(start_line + rel);
    }
    find_line_containing(text, &key_needle).or_else(|| find_line_containing(text, key))
}

fn find_line_containing(text: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    text.lines().position(|l| l.contains(needle))
}

fn byte_offset_to_line(text: &str, offset: usize) -> usize {
    let capped = offset.min(text.len());
    text.as_bytes()[..capped]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
}

fn make_diagnostic(text: &str, line: usize, severity: u8, code: &str, message: String) -> Value {
    let end_char = text
        .lines()
        .nth(line)
        .map_or(0, |l| l.trim_end_matches('\r').encode_utf16().count());
    json!({
        "range": {
            "start": { "line": line, "character": 0 },
            "end": { "line": line, "character": end_char }
        },
        "severity": severity,
        "code": code,
        "source": "pactox",
        "message": message
    })
}
