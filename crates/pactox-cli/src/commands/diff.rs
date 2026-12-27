//! Handler for `pactox diff`.

use std::path::PathBuf;

use anyhow::Result;
use clap::Args;
use pactox_core::{
    DiffOptions, Severity, TokenBudget, compute_scorecard, diff_snapshots_with_options,
    evaluate_budget, render_diff_json,
};

use crate::commands::{
    DEFAULT_TIMEOUT_SECS, OutputFormat, normalize_sarif_uri, print_capture_timing, render_output,
};
use crate::config::load_config;
use crate::exit_codes::{self, ExitPolicy};
use crate::source::{load_snapshot, resolve_snapshot};

/// Arguments for `pactox diff`.
#[derive(Debug, Args)]
pub(crate) struct DiffArgs {
    /// Base contract snapshot path (defaults to `lockfile` from `.pactox.toml`).
    #[arg(long)]
    pub(crate) base: Option<PathBuf>,
    /// Head contract snapshot path.
    #[arg(long)]
    pub(crate) head: Option<PathBuf>,
    /// Command string to capture the head contract live over `stdio`.
    #[arg(long)]
    pub(crate) head_stdio: Option<String>,
    /// Streamable HTTP or legacy SSE MCP endpoint URL for the head contract.
    #[arg(long)]
    pub(crate) head_http: Option<String>,
    /// Optional HTTP header in `Name: Value` format (repeatable).
    #[arg(short = 'H', long = "header")]
    pub(crate) headers: Vec<String>,
    /// Per-request timeout in seconds for live capture.
    #[arg(long)]
    pub(crate) timeout: Option<u64>,
    /// Optional path to a `.pactox.toml` configuration file.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Minimum severity for security findings to fail CI.
    #[arg(long)]
    pub(crate) fail_on: Option<Severity>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub(crate) format: OutputFormat,
}

/// Compares a base and head contract snapshot and prints the diff report.
pub(crate) fn handle_diff(args: DiffArgs) -> Result<i32> {
    let cfg = load_config(args.config.as_deref())?;
    let base_path = args.base.unwrap_or_else(|| PathBuf::from(&cfg.lockfile));
    let base_snap = load_snapshot(&base_path)?;
    let timeout_secs = args.timeout.unwrap_or(DEFAULT_TIMEOUT_SECS);
    let (head_snap, timing) = resolve_snapshot(
        args.head.as_deref(),
        args.head_stdio.as_deref(),
        args.head_http.as_deref(),
        &args.headers,
        timeout_secs,
    )?;
    let diff_opts = DiffOptions {
        detect_description_drift: cfg.diff.detect_description_drift,
    };
    let diff = diff_snapshots_with_options(&base_snap, &head_snap, &diff_opts);
    let budget = TokenBudget {
        max_total: cfg.tokens.max_total,
        max_delta: cfg.tokens.max_delta,
        warn_per_tool: cfg.tokens.warn_per_tool,
    };
    let tokens = evaluate_budget(&head_snap, Some(&base_snap), &budget);
    let scorecard = compute_scorecard(&diff.findings);
    let artifact_uri = match args.head.as_deref() {
        Some(path) => normalize_sarif_uri(path),
        None => cfg.lockfile.clone(),
    };
    let rendered = match args.format {
        OutputFormat::Json => render_diff_json(&diff, scorecard, &tokens)?,
        other => render_output(
            other,
            &head_snap.server.name,
            scorecard,
            &tokens,
            &diff.findings,
            &artifact_uri,
        )?,
    };
    print!("{rendered}");
    if matches!(args.format, OutputFormat::Terminal) {
        if let Some(t) = timing {
            print_capture_timing(&t);
        }
        println!("Recommended SemVer bump: {}", diff.semver_bump);
    }
    let policy = ExitPolicy {
        fail_on_breaking: cfg.diff.fail_on_breaking,
        compat_fail_on_warning: cfg.compat.fail_on_warning,
        security_fail_on: args.fail_on.unwrap_or(cfg.security.fail_on),
    };
    Ok(exit_codes::exit_code_for_findings(&diff.findings, &policy))
}
