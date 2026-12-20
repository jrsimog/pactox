//! Deterministic token cost estimation and PR budget evaluation.

use std::io::{self, Write};

use serde::{Deserialize, Serialize};

use crate::model::ContractSnapshot;
use crate::rules::{Finding, find_rule};

/// Configured ceilings for MCP catalog token usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenBudget {
    /// Maximum allowed total tokens across all exposed tools.
    pub max_total: usize,
    /// Maximum allowed token increase compared to a baseline snapshot.
    pub max_delta: isize,
    /// Optional warning ceiling for a single tool definition.
    pub warn_per_tool: Option<usize>,
}

impl Default for TokenBudget {
    fn default() -> Self {
        Self {
            max_total: 4_000,
            max_delta: 300,
            warn_per_tool: Some(350),
        }
    }
}

/// Token footprint of a single tool definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolTokenCount {
    /// Tool identifier.
    pub name: String,
    /// Estimated tokens injected per LLM turn.
    pub tokens: usize,
}

/// Aggregate token usage report for an MCP contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenReport {
    /// Total estimated tokens across all tools.
    pub total_tokens: usize,
    /// Signed token delta relative to an optional baseline contract.
    pub delta_tokens: Option<isize>,
    /// Per-tool token breakdown sorted descending by cost.
    pub per_tool: Vec<ToolTokenCount>,
    /// Budget threshold findings.
    pub findings: Vec<Finding>,
}

struct ByteCounter(usize);

impl Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Estimates token count deterministically using a 4-bytes-per-token ceiling approximation.
#[must_use]
pub fn estimate_tokens(snapshot: &ContractSnapshot) -> Vec<ToolTokenCount> {
    let mut counts: Vec<ToolTokenCount> = snapshot
        .tools
        .iter()
        .map(|tool| {
            let mut counter = ByteCounter(0);
            let _ = serde_json::to_writer(&mut counter, tool);
            let tokens = counter.0.div_ceil(4);
            ToolTokenCount {
                name: tool.name.clone(),
                tokens,
            }
        })
        .collect();
    counts.sort_by(|a, b| b.tokens.cmp(&a.tokens).then_with(|| a.name.cmp(&b.name)));
    counts
}

/// Evaluates catalog token cost, per-tool warnings, and optional PR delta against `budget`.
#[must_use]
pub fn evaluate_budget(
    snapshot: &ContractSnapshot,
    baseline: Option<&ContractSnapshot>,
    budget: &TokenBudget,
) -> TokenReport {
    let per_tool = estimate_tokens(snapshot);
    let total_tokens: usize = per_tool.iter().map(|t| t.tokens).sum();
    let mut findings = Vec::new();

    if total_tokens > budget.max_total
        && let Some(spec) = find_rule("PX-TOK-001")
    {
        findings.push(Finding::from_spec(
            spec,
            format!("server:{}", snapshot.server.name),
            format!(
                "catalog costs ~{total_tokens} tokens/turn, exceeding max_total {}",
                budget.max_total
            ),
        ));
    }

    if let Some(limit) = budget.warn_per_tool
        && let Some(spec) = find_rule("PX-TOK-003")
    {
        for tool in &per_tool {
            if tool.tokens > limit {
                findings.push(Finding::from_spec(
                    spec,
                    format!("tool:{}", tool.name),
                    format!(
                        "tool `{}` costs ~{} tokens/turn, exceeding warn_per_tool {limit}",
                        tool.name, tool.tokens
                    ),
                ));
            }
        }
    }

    let delta_tokens = baseline.map(|base| {
        let base_total: usize = estimate_tokens(base).iter().map(|t| t.tokens).sum();
        let diff = isize::try_from(total_tokens)
            .unwrap_or(isize::MAX)
            .saturating_sub(isize::try_from(base_total).unwrap_or(isize::MAX));
        if diff > budget.max_delta
            && let Some(spec) = find_rule("PX-TOK-002")
        {
            findings.push(Finding::from_spec(
                spec,
                format!("server:{}", snapshot.server.name),
                format!(
                    "token delta +{diff} exceeds max_delta +{}",
                    budget.max_delta
                ),
            ));
        }
        diff
    });

    TokenReport {
        total_tokens,
        delta_tokens,
        per_tool,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::model::{ServerIdentity, ToolContract};

    #[test]
    fn flags_exceeded_total_delta_and_per_tool_budgets() {
        let base = ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "demo".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools: vec![ToolContract {
                name: "ping".to_string(),
                description: "Ping".to_string(),
                input_schema: json!({"type": "object", "properties": {}}),
                output_schema: None,
                annotations: None,
            }],
            resources: vec![],
            prompts: vec![],
        };
        let mut head = base.clone();
        head.tools.push(ToolContract {
            name: "verbose".to_string(),
            description: "x".repeat(400),
            input_schema: json!({"type": "object", "properties": {}}),
            output_schema: None,
            annotations: None,
        });

        let report = evaluate_budget(
            &head,
            Some(&base),
            &TokenBudget {
                max_total: 50,
                max_delta: 20,
                warn_per_tool: Some(60),
            },
        );
        assert!(report.findings.iter().any(|f| f.rule_id.0 == "PX-TOK-001"));
        assert!(report.findings.iter().any(|f| f.rule_id.0 == "PX-TOK-002"));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id.0 == "PX-TOK-003" && f.target == "tool:verbose")
        );
        assert!(report.delta_tokens.unwrap() > 20);
    }
}
