//! Output renderers for terminal, sanitized Markdown, JSON, and SARIF 2.1.0.

use std::collections::BTreeSet;
use std::fmt::Write;

use serde_json::{Value, json};

use crate::diff::DiffReport;
use crate::error::CoreError;
use crate::rules::{Finding, RULE_CATALOG};
use crate::score::Scorecard;
use crate::tokens::TokenReport;

/// Renders a concise terminal scorecard and findings summary.
#[must_use]
pub fn render_terminal(
    server_name: &str,
    scorecard: Scorecard,
    tokens: &TokenReport,
    findings: &[Finding],
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        &mut out,
        "pactox report - {server_name} | Score: {}/100 (Grade {}) | Tokens/turn: ~{}",
        scorecard.score, scorecard.grade, tokens.total_tokens
    );
    if let Some(delta) = tokens.delta_tokens {
        let sign = if delta >= 0 { "+" } else { "" };
        let _ = writeln!(&mut out, "Token delta vs baseline: {sign}{delta}");
    }
    if findings.is_empty() {
        let _ = writeln!(&mut out, "No findings detected.");
        return out;
    }
    for f in findings {
        let _ = writeln!(
            &mut out,
            "[{}] {} ({}) - {}",
            f.severity, f.rule_id, f.target, f.message
        );
    }
    out
}

/// Renders a GitHub PR summary in Markdown with mentions, pipes, and HTML neutralized.
#[must_use]
pub fn render_markdown(
    server_name: &str,
    scorecard: Scorecard,
    tokens: &TokenReport,
    findings: &[Finding],
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        &mut out,
        "## pactox report: `{}`",
        sanitize_md_code(server_name)
    );
    let _ = writeln!(
        &mut out,
        "\n- **Score:** {}/100 (Grade **{}**)\n- **Estimated tokens/turn:** ~{}\n- **Findings:** {}\n",
        scorecard.score,
        scorecard.grade,
        tokens.total_tokens,
        findings.len()
    );
    if findings.is_empty() {
        let _ = writeln!(&mut out, "No issues found.");
        return out;
    }
    let _ = writeln!(&mut out, "| Severity | Rule | Target | Message |");
    let _ = writeln!(&mut out, "| :--- | :--- | :--- | :--- |");
    for f in findings {
        let _ = writeln!(
            &mut out,
            "| {} | `{}` | `{}` | {} |",
            f.severity,
            sanitize_md_code(&f.rule_id.0),
            sanitize_md_code(&f.target),
            sanitize_md_text(&f.message)
        );
    }
    out
}

/// Renders findings as a SARIF 2.1.0 JSON document compatible with GitHub Code Scanning.
///
/// # Errors
///
/// Returns [`CoreError::Serialization`] if JSON encoding fails.
pub fn render_sarif(findings: &[Finding], artifact_uri: &str) -> Result<String, CoreError> {
    let uri = if artifact_uri.is_empty() {
        "mcp.lock.json"
    } else {
        artifact_uri
    };

    let mut rules: Vec<Value> = RULE_CATALOG
        .iter()
        .map(|spec| {
            json!({
                "id": spec.id,
                "name": spec.id,
                "shortDescription": { "text": spec.title },
                "fullDescription": { "text": spec.rationale },
                "help": { "text": spec.remediation },
                "defaultConfiguration": { "level": spec.severity.sarif_level() },
                "properties": {
                    "tags": ["mcp", spec.category.to_string()]
                }
            })
        })
        .collect();

    let mut known_ids: BTreeSet<&str> = RULE_CATALOG.iter().map(|s| s.id).collect();
    for f in findings {
        if known_ids.insert(f.rule_id.0.as_str()) {
            rules.push(json!({
                "id": f.rule_id.0,
                "name": f.rule_id.0,
                "shortDescription": { "text": format!("Custom policy rule {}", f.rule_id.0) },
                "defaultConfiguration": { "level": f.severity.sarif_level() },
                "properties": {
                    "tags": ["mcp", "custom", f.category.to_string()]
                }
            }));
        }
    }

    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule_id.0,
                "level": f.severity.sarif_level(),
                "message": { "text": format!("[{}] {}", f.target, f.message) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri },
                        "region": { "startLine": 1 }
                    },
                    "logicalLocations": [{
                        "fullyQualifiedName": f.target,
                        "kind": "member"
                    }]
                }]
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pactox",
                    "informationUri": "https://jrsimog.github.io/pactox/",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules
                }
            },
            "results": results
        }]
    });

    Ok(serde_json::to_string_pretty(&sarif)?)
}

/// Renders a structured JSON report for automation pipelines.
///
/// # Errors
///
/// Returns [`CoreError::Serialization`] if JSON encoding fails.
pub fn render_json(
    scorecard: Scorecard,
    tokens: &TokenReport,
    findings: &[Finding],
) -> Result<String, CoreError> {
    let payload = json!({
        "scorecard": scorecard,
        "tokens": tokens,
        "findings": findings,
    });
    Ok(serde_json::to_string_pretty(&payload)?)
}

/// Renders a structured JSON diff report including `semver_bump` and `changes`.
///
/// # Errors
///
/// Returns [`CoreError::Serialization`] if JSON encoding fails.
pub fn render_diff_json(
    diff: &DiffReport,
    scorecard: Scorecard,
    tokens: &TokenReport,
) -> Result<String, CoreError> {
    let payload = json!({
        "semver_bump": diff.semver_bump,
        "changes": diff.changes,
        "scorecard": scorecard,
        "tokens": tokens,
        "findings": diff.findings,
    });
    Ok(serde_json::to_string_pretty(&payload)?)
}

pub(crate) fn sanitize_md_code(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '`' => out.push('\''),
            '|' => out.push_str("\\|"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' | '\n' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn sanitize_md_text(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '|' => escaped.push_str("\\|"),
            '\r' | '\n' => escaped.push(' '),
            _ => escaped.push(ch),
        }
    }

    let mut out = String::with_capacity(escaped.len());
    let bytes = escaped.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let preceded_by_alnum = i > 0 && bytes[i - 1].is_ascii_alphanumeric();
            let mut j = i + 1;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'-')
            {
                j += 1;
            }
            if !preceded_by_alnum && j > i + 1 {
                out.push('`');
                out.push_str(&escaped[i..j]);
                out.push('`');
                i = j;
                continue;
            }
        }
        let Some(ch) = escaped[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::find_rule;
    use crate::score::compute_scorecard;
    use crate::tokens::TokenReport;

    #[test]
    fn markdown_neutralizes_mentions_pipes_and_html_without_invisible_chars() {
        let spec = find_rule("PX-SEC-003").unwrap();
        let findings = vec![Finding::from_spec(
            spec,
            "tool:a",
            "ping @alice <script> | test a@b.com",
        )];
        let tokens = TokenReport {
            total_tokens: 10,
            delta_tokens: None,
            per_tool: vec![],
            findings: vec![],
        };
        let md = render_markdown("srv<1>", compute_scorecard(&findings), &tokens, &findings);
        assert!(!md.contains('\u{200b}'));
        assert!(md.contains("`@alice`"));
        assert!(md.contains("&lt;script&gt;"));
        assert!(md.contains("srv&lt;1&gt;"));
        assert!(md.contains("\\|"));
        assert!(md.contains("a@b.com"));
    }

    #[test]
    fn sarif_contains_driver_rules_and_relative_artifact_uri() {
        let spec = find_rule("PX-CMP-001").unwrap();
        let findings = vec![Finding::from_spec(spec, "tool:search", "missing field")];
        let out = render_sarif(&findings, "snapshots/head.json").unwrap();
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["version"], "2.1.0");
        assert!(
            !parsed["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            parsed["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"],
            "snapshots/head.json"
        );
    }

    #[test]
    fn diff_json_includes_semver_bump_and_changes() {
        use crate::diff::{ChangeKind, ContractChange, SemVerBump};

        let diff = DiffReport {
            semver_bump: SemVerBump::Minor,
            changes: vec![ContractChange {
                kind: ChangeKind::Additive,
                target: "tool:extra".to_string(),
                summary: "tool `extra` was added".to_string(),
            }],
            findings: vec![],
        };
        let tokens = TokenReport {
            total_tokens: 42,
            delta_tokens: Some(12),
            per_tool: vec![],
            findings: vec![],
        };
        let out = render_diff_json(&diff, compute_scorecard(&[]), &tokens).unwrap();
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["semver_bump"], "minor");
        assert_eq!(parsed["changes"].as_array().unwrap().len(), 1);
    }
}
