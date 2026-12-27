//! CLI subcommand handlers and shared output formatting helpers.

pub(crate) mod check;
pub(crate) mod compat;
pub(crate) mod diff;
pub(crate) mod fix;
pub(crate) mod init;
pub(crate) mod scan;
pub(crate) mod smoke;

use std::path::{Path, PathBuf};

use anyhow::Result;
use clap::{Args, ValueEnum};
use pactox_core::{
    Finding, Scorecard, TokenReport, render_html, render_json, render_markdown, render_sarif,
    render_terminal,
};
use pactox_transport::CaptureTiming;

use crate::config::load_config;
use crate::exit_codes;
use crate::fs_atomic::write_file_atomic;
use crate::source::resolve_snapshot;

/// Default per-request timeout in seconds for live MCP transport captures.
pub(crate) const DEFAULT_TIMEOUT_SECS: u64 = 15;

/// Output formats supported by audit subcommands.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum OutputFormat {
    Terminal,
    Markdown,
    Json,
    Sarif,
    Html,
}

/// Output formats supported by `pactox smoke`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum SmokeFormat {
    Terminal,
    Json,
}

/// Arguments for `pactox snapshot`.
#[derive(Debug, Args)]
pub(crate) struct SnapshotArgs {
    /// Path to an existing JSON snapshot to canonicalize.
    #[arg(long)]
    pub(crate) input: Option<PathBuf>,
    /// Command string to launch a live MCP server over `stdio`.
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
    /// Destination lockfile path (defaults to `lockfile` from `.pactox.toml`).
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
    /// Optional path to a `.pactox.toml` configuration file.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
}

/// Captures, canonicalizes, and atomically writes a contract snapshot lockfile.
pub(crate) fn handle_snapshot(args: SnapshotArgs) -> Result<i32> {
    let cfg = load_config(args.config.as_deref())?;
    let target_output = args.output.unwrap_or_else(|| PathBuf::from(&cfg.lockfile));
    let timeout_secs = args.timeout.unwrap_or(DEFAULT_TIMEOUT_SECS);
    let (raw_snap, timing) = resolve_snapshot(
        args.input.as_deref(),
        args.stdio.as_deref(),
        args.http.as_deref(),
        &args.headers,
        timeout_secs,
    )?;
    let snap = raw_snap.canonicalized();
    let digest = snap.compute_digest()?;
    let encoded = serde_json::to_string_pretty(&snap)?;
    write_file_atomic(&target_output, &encoded)?;
    println!(
        "Wrote canonical snapshot to {} (sha256: {digest})",
        target_output.display()
    );
    if let Some(t) = timing {
        print_capture_timing(&t);
    }
    Ok(exit_codes::EXIT_OK)
}

/// Normalizes a filesystem path to a relative POSIX-style SARIF artifact URI.
pub(crate) fn normalize_sarif_uri(path: &Path) -> String {
    let candidate = if path.is_absolute() {
        std::env::current_dir()
            .ok()
            .and_then(|cwd| path.strip_prefix(cwd).ok().map(Path::to_path_buf))
            .unwrap_or_else(|| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    let raw = candidate.to_string_lossy().replace('\\', "/");
    let stripped = raw.trim_start_matches("./");
    if stripped.is_empty() {
        "mcp.lock.json".to_string()
    } else {
        stripped.to_string()
    }
}

/// Renders single-server audit findings into the requested output format.
pub(crate) fn render_output(
    format: OutputFormat,
    server_name: &str,
    scorecard: Scorecard,
    tokens: &TokenReport,
    findings: &[Finding],
    artifact_uri: &str,
) -> Result<String> {
    match format {
        OutputFormat::Terminal => Ok(render_terminal(server_name, scorecard, tokens, findings)),
        OutputFormat::Markdown => Ok(render_markdown(server_name, scorecard, tokens, findings)),
        OutputFormat::Json => Ok(render_json(scorecard, tokens, findings)?),
        OutputFormat::Sarif => Ok(render_sarif(findings, artifact_uri)?),
        OutputFormat::Html => Ok(render_html(server_name, scorecard, tokens, findings)),
    }
}

/// Prints capture timing details for terminal output.
pub(crate) fn print_capture_timing(timing: &CaptureTiming) {
    println!(
        "Capture timing: initialize {}ms, tools/list {}ms",
        timing.initialize_ms, timing.tools_list_ms
    );
}
