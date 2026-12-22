//! Multi-server MCP contract auditing and cross-server tool shadowing detection.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use serde::Serialize;

use crate::compat::{Provider, check_compatibility};
use crate::error::CoreError;
use crate::model::ContractSnapshot;
use crate::report::{sanitize_md_code, sanitize_md_text};
use crate::rules::{Finding, find_rule};
use crate::score::{Scorecard, compute_scorecard};
use crate::security::{SecurityOptions, scan_security_with_options};
use crate::tokens::{TokenBudget, evaluate_budget};

/// Contract snapshot paired with its logical identifier from an MCP client configuration.
#[derive(Debug, Clone)]
pub struct NamedSnapshot {
    /// Configured server key, such as `github` or `filesystem`.
    pub server_id: String,
    /// Captured contract snapshot for the server.
    pub snapshot: ContractSnapshot,
}

/// Per-server audit summary included inside a [`MultiServerReport`].
#[derive(Debug, Clone, Serialize)]
pub struct ServerAuditSummary {
    /// Configured server key.
    pub server_id: String,
    /// Self-reported server name from `initialize`.
    pub server_name: String,
    /// Total tools exposed by the server.
    pub tool_count: usize,
    /// Estimated total catalog tokens per turn.
    pub total_tokens: usize,
    /// Deterministic health scorecard for the server.
    pub scorecard: Scorecard,
    /// Findings emitted while auditing this server.
    pub findings: Vec<Finding>,
}

/// Aggregated report produced by auditing multiple MCP servers together.
#[derive(Debug, Clone, Serialize)]
pub struct MultiServerReport {
    /// Per-server audit summaries ordered deterministically by configuration order.
    pub servers: Vec<ServerAuditSummary>,
    /// Findings that span multiple servers, such as tool name collisions (`PX-SEC-005`).
    pub cross_server_findings: Vec<Finding>,
    /// Combined count of tools across all audited servers.
    pub total_tools: usize,
    /// Combined estimated tokens per turn across all audited servers.
    pub total_tokens: usize,
    /// Aggregate scorecard across all server and cross-server findings.
    pub overall_scorecard: Scorecard,
}

impl MultiServerReport {
    /// Returns a flat vector combining all per-server and cross-server findings.
    #[must_use]
    pub fn all_findings(&self) -> Vec<Finding> {
        let mut all = Vec::new();
        for server in &self.servers {
            for finding in &server.findings {
                let mut scoped = finding.clone();
                if !scoped
                    .target
                    .starts_with(&format!("{}::", server.server_id))
                {
                    scoped.target = format!("{}::{}", server.server_id, scoped.target);
                }
                all.push(scoped);
            }
        }
        all.extend(self.cross_server_findings.iter().cloned());
        all
    }
}

/// Detects duplicate tool names exposed by two or more distinct servers (`PX-SEC-005`).
#[must_use]
pub fn scan_cross_server_collisions(snapshots: &[NamedSnapshot]) -> Vec<Finding> {
    let mut owners: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for entry in snapshots {
        for tool in &entry.snapshot.tools {
            owners
                .entry(tool.name.as_str())
                .or_default()
                .insert(entry.server_id.as_str());
        }
    }

    let Some(spec) = find_rule("PX-SEC-005") else {
        return Vec::new();
    };

    let mut findings = Vec::new();
    for (tool_name, servers) in owners {
        if servers.len() >= 2 {
            let joined = servers.into_iter().collect::<Vec<_>>().join(", ");
            findings.push(Finding::from_spec(
                spec,
                format!("tool:{tool_name}"),
                format!(
                    "tool `{tool_name}` is exposed by multiple servers ({joined}), risking shadowing"
                ),
            ));
        }
    }
    findings
}

/// Audits each configured server and checks for cross-server tool shadowing.
#[must_use]
pub fn audit_multi_server(
    snapshots: &[NamedSnapshot],
    providers: &[Provider],
    budget: &TokenBudget,
    security: &SecurityOptions,
) -> MultiServerReport {
    let mut servers = Vec::with_capacity(snapshots.len());
    let mut total_tools = 0usize;
    let mut total_tokens = 0usize;

    for entry in snapshots {
        let mut findings = check_compatibility(&entry.snapshot, providers);
        findings.extend(scan_security_with_options(&entry.snapshot, security));
        let token_report = evaluate_budget(&entry.snapshot, None, budget);
        findings.extend(token_report.findings);

        let scorecard = compute_scorecard(&findings);
        let tool_count = entry.snapshot.tools.len();
        total_tools += tool_count;
        total_tokens += token_report.total_tokens;

        servers.push(ServerAuditSummary {
            server_id: entry.server_id.clone(),
            server_name: entry.snapshot.server.name.clone(),
            tool_count,
            total_tokens: token_report.total_tokens,
            scorecard,
            findings,
        });
    }

    let cross_server_findings = scan_cross_server_collisions(snapshots);
    let mut all_findings = Vec::new();
    for server in &servers {
        all_findings.extend(server.findings.iter().cloned());
    }
    all_findings.extend(cross_server_findings.iter().cloned());
    let overall_scorecard = compute_scorecard(&all_findings);

    MultiServerReport {
        servers,
        cross_server_findings,
        total_tools,
        total_tokens,
        overall_scorecard,
    }
}

/// Renders a concise terminal summary of a multi-server audit.
#[must_use]
pub fn render_multi_terminal(report: &MultiServerReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        &mut out,
        "pactox scan - {} server(s) | Tools: {} | Tokens/turn: ~{} | Score: {}/100 (Grade {})",
        report.servers.len(),
        report.total_tools,
        report.total_tokens,
        report.overall_scorecard.score,
        report.overall_scorecard.grade
    );
    for server in &report.servers {
        let _ = writeln!(
            &mut out,
            "  - {} ({}) | Tools: {} | Tokens: ~{} | Score: {}/100 (Grade {}) | Findings: {}",
            server.server_id,
            server.server_name,
            server.tool_count,
            server.total_tokens,
            server.scorecard.score,
            server.scorecard.grade,
            server.findings.len()
        );
        for f in &server.findings {
            let _ = writeln!(
                &mut out,
                "    [{}] {} ({}) - {}",
                f.severity, f.rule_id, f.target, f.message
            );
        }
    }
    for f in &report.cross_server_findings {
        let _ = writeln!(
            &mut out,
            "[{}] {} ({}) - {}",
            f.severity, f.rule_id, f.target, f.message
        );
    }
    out
}

/// Renders a sanitized Markdown summary for a multi-server audit.
#[must_use]
pub fn render_multi_markdown(report: &MultiServerReport) -> String {
    let mut out = String::new();
    let _ = writeln!(&mut out, "## pactox multi-server scan");
    let _ = writeln!(
        &mut out,
        "\n- **Servers:** {}\n- **Total tools:** {}\n- **Estimated tokens/turn:** ~{}\n- **Overall score:** {}/100 (Grade **{}**)\n",
        report.servers.len(),
        report.total_tools,
        report.total_tokens,
        report.overall_scorecard.score,
        report.overall_scorecard.grade
    );
    let _ = writeln!(&mut out, "| Server | Tools | Tokens | Score | Findings |");
    let _ = writeln!(&mut out, "| :--- | ---: | ---: | ---: | ---: |");
    for s in &report.servers {
        let _ = writeln!(
            &mut out,
            "| `{}` | {} | ~{} | {}/100 ({}) | {} |",
            sanitize_md_code(&s.server_id),
            s.tool_count,
            s.total_tokens,
            s.scorecard.score,
            s.scorecard.grade,
            s.findings.len()
        );
    }
    let all = report.all_findings();
    if all.is_empty() {
        let _ = writeln!(&mut out, "\nNo issues found.");
        return out;
    }
    let _ = writeln!(&mut out, "\n| Severity | Rule | Target | Message |");
    let _ = writeln!(&mut out, "| :--- | :--- | :--- | :--- |");
    for f in &all {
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

/// Renders a multi-server audit report as pretty-printed JSON.
///
/// # Errors
///
/// Returns [`CoreError::Serialization`] if JSON encoding fails.
pub fn render_multi_json(report: &MultiServerReport) -> Result<String, CoreError> {
    Ok(serde_json::to_string_pretty(report)?)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::model::{ServerIdentity, ToolAnnotations, ToolContract};

    fn make_snap(name: &str, tool_names: &[&str]) -> ContractSnapshot {
        ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: name.to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools: tool_names
                .iter()
                .map(|t| ToolContract {
                    name: (*t).to_string(),
                    description: format!("Run {t}"),
                    input_schema: json!({"type": "object", "properties": {}}),
                    output_schema: None,
                    annotations: Some(ToolAnnotations {
                        read_only_hint: Some(true),
                        ..ToolAnnotations::default()
                    }),
                })
                .collect(),
            resources: vec![],
            prompts: vec![],
        }
    }

    #[test]
    fn clean_multi_server_catalog_reports_no_collisions() {
        let snaps = vec![
            NamedSnapshot {
                server_id: "alpha".to_string(),
                snapshot: make_snap("alpha-srv", &["alpha_read"]),
            },
            NamedSnapshot {
                server_id: "beta".to_string(),
                snapshot: make_snap("beta-srv", &["beta_list"]),
            },
        ];
        let report = audit_multi_server(
            &snaps,
            Provider::default_profiles(),
            &TokenBudget::default(),
            &SecurityOptions::default(),
        );
        assert!(report.cross_server_findings.is_empty());
        assert_eq!(report.total_tools, 2);
        assert_eq!(report.overall_scorecard.score, 100);
        assert!(render_multi_json(&report).is_ok());
    }

    #[test]
    fn detects_cross_server_tool_shadowing() {
        let snaps = vec![
            NamedSnapshot {
                server_id: "server_a".to_string(),
                snapshot: make_snap("a", &["shared_search", "unique_a"]),
            },
            NamedSnapshot {
                server_id: "server_b".to_string(),
                snapshot: make_snap("b", &["shared_search", "unique_b"]),
            },
        ];
        let collisions = scan_cross_server_collisions(&snaps);
        assert_eq!(collisions.len(), 1);
        assert_eq!(collisions[0].rule_id.0, "PX-SEC-005");
        assert_eq!(collisions[0].target, "tool:shared_search");
        assert!(collisions[0].message.contains("server_a"));
        assert!(collisions[0].message.contains("server_b"));
    }
}
