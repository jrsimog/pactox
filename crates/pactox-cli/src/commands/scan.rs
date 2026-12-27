//! Handler for `pactox scan` with bounded concurrent server capture.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use clap::Args;
use pactox_core::{
    Finding, MultiServerReport, NamedSnapshot, Provider, SecurityOptions, Severity, TokenBudget,
    audit_multi_server, compute_scorecard, evaluate_custom_rules, render_multi_html,
    render_multi_json, render_multi_markdown, render_multi_terminal, render_sarif,
};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::commands::{DEFAULT_TIMEOUT_SECS, OutputFormat, normalize_sarif_uri};
use crate::config::{load_config, load_custom_rules};
use crate::exit_codes::{self, ExitPolicy};
use crate::fs_atomic::write_report_file;
use crate::mcp_config::{ConfiguredServer, load_mcp_config};
use crate::source::capture_configured_server_async;

const MAX_CONCURRENT_CAPTURES: usize = 4;

type CaptureFailure = (String, String);
type CaptureBatch = (Vec<NamedSnapshot>, Vec<CaptureFailure>);

/// Arguments for `pactox scan`.
#[derive(Debug, Args)]
pub(crate) struct ScanArgs {
    /// Path to an MCP client JSON config (`.mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`).
    #[arg(long)]
    pub(crate) mcp_config: PathBuf,
    /// Per-request timeout in seconds for each server capture.
    #[arg(long)]
    pub(crate) timeout: Option<u64>,
    /// Optional path to a `.pactox.toml` configuration file.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Comma-separated compatibility profiles overriding `.pactox.toml`.
    #[arg(long, value_delimiter = ',')]
    pub(crate) providers: Option<Vec<Provider>>,
    /// Minimum severity for security and annotation findings to fail CI.
    #[arg(long)]
    pub(crate) fail_on: Option<Severity>,
    /// Optional path to a custom declarative rules TOML file (`[[rules]]`).
    #[arg(long)]
    pub(crate) rules: Option<PathBuf>,
    /// Optional path to additionally write a SARIF 2.1.0 report in the same pass.
    #[arg(long)]
    pub(crate) sarif_out: Option<PathBuf>,
    /// Optional path to additionally write a Markdown summary in the same pass.
    #[arg(long)]
    pub(crate) markdown_out: Option<PathBuf>,
    /// Optional path to additionally write an offline interactive HTML dashboard.
    #[arg(long)]
    pub(crate) html_out: Option<PathBuf>,
    /// Output format written to stdout.
    #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub(crate) format: OutputFormat,
}

/// Audits every enabled MCP server declared in a client config file and detects tool shadowing.
pub(crate) fn handle_scan(args: ScanArgs) -> Result<i32> {
    let cfg = load_config(args.config.as_deref())?;
    let timeout_secs = args.timeout.unwrap_or(DEFAULT_TIMEOUT_SECS);
    let entries = load_mcp_config(&args.mcp_config)?;
    if entries.is_empty() {
        bail!(
            "no enabled MCP servers found in {}",
            args.mcp_config.display()
        );
    }

    let (snapshots, failed_captures) = capture_servers_concurrently(&entries, timeout_secs)?;
    if snapshots.is_empty() {
        let summary = failed_captures
            .iter()
            .map(|(id, msg)| format!("`{id}`: {msg}"))
            .collect::<Vec<_>>()
            .join("; ");
        bail!("failed to capture all configured MCP servers: {summary}");
    }
    for (id, msg) in &failed_captures {
        eprintln!("warning: failed to capture server `{id}`: {msg}");
    }

    let active_providers = args.providers.clone().unwrap_or(cfg.compat.providers);
    let sec_opts = SecurityOptions {
        unicode_scan: cfg.security.unicode_scan,
        ansi_scan: cfg.security.ansi_scan,
        annotation_audit: cfg.security.annotation_audit,
        prompt_injection_scan: cfg.security.prompt_injection_scan,
    };
    let budget = TokenBudget {
        max_total: cfg.tokens.max_total,
        max_delta: cfg.tokens.max_delta,
        warn_per_tool: cfg.tokens.warn_per_tool,
    };
    let custom_rules_path = args
        .rules
        .clone()
        .or_else(|| cfg.security.rules_file.map(PathBuf::from));
    let custom_rule_set = match &custom_rules_path {
        Some(path) => Some(load_custom_rules(path)?),
        None => None,
    };

    let mut report = audit_multi_server(&snapshots, &active_providers, &budget, &sec_opts);
    if let Some(rule_set) = &custom_rule_set {
        apply_custom_rules(&mut report, &snapshots, rule_set);
    }
    let all_findings = report.all_findings();
    let artifact_uri = normalize_sarif_uri(&args.mcp_config);
    write_side_outputs(&args, &report, &all_findings, &artifact_uri)?;

    let rendered = match args.format {
        OutputFormat::Terminal => render_multi_terminal(&report),
        OutputFormat::Markdown => render_multi_markdown(&report),
        OutputFormat::Json => render_multi_json(&report)?,
        OutputFormat::Sarif => render_sarif(&all_findings, &artifact_uri)?,
        OutputFormat::Html => render_multi_html(&report),
    };
    print!("{rendered}");

    if !failed_captures.is_empty() {
        return Ok(exit_codes::EXIT_RUNTIME);
    }
    let policy = ExitPolicy {
        fail_on_breaking: cfg.diff.fail_on_breaking,
        compat_fail_on_warning: cfg.compat.fail_on_warning,
        security_fail_on: args.fail_on.unwrap_or(cfg.security.fail_on),
    };
    Ok(exit_codes::exit_code_for_findings(&all_findings, &policy))
}

fn capture_servers_concurrently(
    entries: &[ConfiguredServer],
    timeout_secs: u64,
) -> Result<CaptureBatch> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to initialize async runtime for MCP scan")?;
    let total = entries.len();
    let raw_results = runtime.block_on(async move {
        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CAPTURES));
        let mut join_set = JoinSet::new();
        for (idx, entry) in entries.iter().cloned().enumerate() {
            let sem = Arc::clone(&semaphore);
            join_set.spawn(async move {
                let outcome = match sem.acquire_owned().await {
                    Ok(permit) => {
                        let res = capture_configured_server_async(&entry, timeout_secs)
                            .await
                            .map(|snapshot| NamedSnapshot {
                                server_id: entry.id.clone(),
                                snapshot,
                            })
                            .map_err(|err| (entry.id, format!("{err:#}")));
                        drop(permit);
                        res
                    }
                    Err(err) => Err((entry.id, format!("capture semaphore closed: {err}"))),
                };
                (idx, outcome)
            });
        }

        let mut collected = Vec::with_capacity(total);
        while let Some(joined) = join_set.join_next().await {
            let item = joined.map_err(|err| anyhow!("MCP capture task failed: {err}"))?;
            collected.push(item);
        }
        Ok::<_, anyhow::Error>(collected)
    })?;
    Ok(partition_ordered_results(total, raw_results))
}

fn partition_ordered_results<T, E>(
    total: usize,
    raw_results: Vec<(usize, Result<T, E>)>,
) -> (Vec<T>, Vec<E>) {
    let mut slots: Vec<Option<Result<T, E>>> = (0..total).map(|_| None).collect();
    for (idx, outcome) in raw_results {
        if let Some(slot) = slots.get_mut(idx) {
            *slot = Some(outcome);
        }
    }
    let mut succeeded = Vec::new();
    let mut failed = Vec::new();
    for outcome in slots.into_iter().flatten() {
        match outcome {
            Ok(item) => succeeded.push(item),
            Err(err) => failed.push(err),
        }
    }
    (succeeded, failed)
}

fn apply_custom_rules(
    report: &mut MultiServerReport,
    snapshots: &[NamedSnapshot],
    rule_set: &pactox_core::CustomRuleSet,
) {
    for (summary, named) in report.servers.iter_mut().zip(snapshots) {
        summary
            .findings
            .extend(evaluate_custom_rules(&named.snapshot, rule_set));
        summary.scorecard = compute_scorecard(&summary.findings);
    }
    report.overall_scorecard = compute_scorecard(&report.all_findings());
}

fn write_side_outputs(
    args: &ScanArgs,
    report: &MultiServerReport,
    all_findings: &[Finding],
    artifact_uri: &str,
) -> Result<()> {
    if let Some(sarif_path) = &args.sarif_out {
        let sarif_payload = render_sarif(all_findings, artifact_uri)?;
        write_report_file(sarif_path, &sarif_payload)?;
    }
    if let Some(md_path) = &args.markdown_out {
        let md_payload = render_multi_markdown(report);
        write_report_file(md_path, &md_payload)?;
    }
    if let Some(html_path) = &args.html_out {
        let html_payload = render_multi_html(report);
        write_report_file(html_path, &html_payload)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partition_ordered_results_preserves_declared_server_order() {
        let out_of_order = vec![
            (3, Ok("delta")),
            (1, Err(("beta", "timeout"))),
            (2, Ok("gamma")),
            (0, Ok("alpha")),
            (4, Err(("epsilon", "refused"))),
        ];
        let (ok, err) = partition_ordered_results(5, out_of_order);
        assert_eq!(ok, vec!["alpha", "gamma", "delta"]);
        assert_eq!(err, vec![("beta", "timeout"), ("epsilon", "refused")]);
    }
}
