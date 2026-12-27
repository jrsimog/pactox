//! Handler for `pactox compat`.

use std::path::PathBuf;

use anyhow::Result;
use clap::Args;
use pactox_core::{Provider, TokenBudget, check_compatibility, compute_scorecard, evaluate_budget};

use crate::commands::{
    DEFAULT_TIMEOUT_SECS, OutputFormat, normalize_sarif_uri, print_capture_timing, render_output,
};
use crate::config::load_config;
use crate::exit_codes::{self, ExitPolicy};
use crate::source::resolve_snapshot;

/// Arguments for `pactox compat`.
#[derive(Debug, Args)]
pub(crate) struct CompatArgs {
    /// Contract snapshot JSON file.
    #[arg(long)]
    pub(crate) input: Option<PathBuf>,
    /// Command string to capture the contract live over `stdio`.
    #[arg(long)]
    pub(crate) stdio: Option<String>,
    /// Streamable HTTP or legacy SSE MCP endpoint URL.
    #[arg(long)]
    pub(crate) http: Option<String>,
    /// Optional HTTP header in `Name: Value` format (repeatable).
    #[arg(short = 'H', long = "header")]
    pub(crate) headers: Vec<String>,
    /// Per-request timeout in seconds for live capture.
    #[arg(long)]
    pub(crate) timeout: Option<u64>,
    /// Comma-separated compatibility profiles (e.g. `claude,gemini,openai-strict`).
    #[arg(long, value_delimiter = ',')]
    pub(crate) providers: Option<Vec<Provider>>,
    /// Fail CI on compatibility warnings below `high`.
    #[arg(long)]
    pub(crate) fail_on_warning: bool,
    /// Optional path to a `.pactox.toml` configuration file.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub(crate) format: OutputFormat,
}

/// Validates tool schemas against configured multi-LLM compatibility profiles.
pub(crate) fn handle_compat(args: CompatArgs) -> Result<i32> {
    let cfg = load_config(args.config.as_deref())?;
    let active_providers = args.providers.unwrap_or(cfg.compat.providers);
    let timeout_secs = args.timeout.unwrap_or(DEFAULT_TIMEOUT_SECS);
    let (snap, timing) = resolve_snapshot(
        args.input.as_deref(),
        args.stdio.as_deref(),
        args.http.as_deref(),
        &args.headers,
        timeout_secs,
    )?;
    let findings = check_compatibility(&snap, &active_providers);
    let budget = TokenBudget {
        max_total: cfg.tokens.max_total,
        max_delta: cfg.tokens.max_delta,
        warn_per_tool: cfg.tokens.warn_per_tool,
    };
    let tokens = evaluate_budget(&snap, None, &budget);
    let scorecard = compute_scorecard(&findings);
    let artifact_uri = match args.input.as_deref() {
        Some(path) => normalize_sarif_uri(path),
        None => cfg.lockfile.clone(),
    };
    let rendered = render_output(
        args.format,
        &snap.server.name,
        scorecard,
        &tokens,
        &findings,
        &artifact_uri,
    )?;
    print!("{rendered}");
    if matches!(args.format, OutputFormat::Terminal)
        && let Some(t) = timing
    {
        print_capture_timing(&t);
    }
    let policy = ExitPolicy {
        fail_on_breaking: cfg.diff.fail_on_breaking,
        compat_fail_on_warning: args.fail_on_warning || cfg.compat.fail_on_warning,
        security_fail_on: cfg.security.fail_on,
    };
    Ok(exit_codes::exit_code_for_findings(&findings, &policy))
}
