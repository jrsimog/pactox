//! Handler for `pactox smoke`.

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::Args;
use pactox_transport::{SmokeOptions, select_safe_smoke_tools};

use crate::commands::SmokeFormat;
use crate::config::{PactoxConfig, load_config};
use crate::exit_codes;
use crate::source::{
    execute_live_smoke, render_smoke_terminal, resolve_live_source, resolve_snapshot,
};

/// Arguments for `pactox smoke`.
#[derive(Debug, Args)]
pub(crate) struct SmokeArgs {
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
    /// Execute eligible tools live via `tools/call` instead of only listing them.
    #[arg(long)]
    pub(crate) execute: bool,
    /// Run safe runtime conformance probes (`PX-CONF-001..006`) during `--execute`.
    #[arg(long)]
    pub(crate) conformance: bool,
    /// Per-request timeout in seconds for live smoke capture and execution.
    #[arg(long)]
    pub(crate) timeout: Option<u64>,
    /// Optional path to a `.pactox.toml` configuration file.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Output format for smoke results.
    #[arg(long, value_enum, default_value_t = SmokeFormat::Terminal)]
    pub(crate) format: SmokeFormat,
}

/// Lists or executes safe read-only smoke tests against an MCP server.
pub(crate) fn handle_smoke(args: SmokeArgs) -> Result<i32> {
    let cfg = load_config(args.config.as_deref())?;
    let timeout_secs = args.timeout.unwrap_or(cfg.smoke.timeout_seconds);
    if args.execute {
        return execute_smoke(&args, &cfg, timeout_secs);
    }
    if args.conformance {
        bail!("--conformance requires --execute");
    }
    list_smoke_tools(&args, &cfg, timeout_secs)
}

fn execute_smoke(args: &SmokeArgs, cfg: &PactoxConfig, timeout_secs: u64) -> Result<i32> {
    let live_source = resolve_live_source(
        args.input.as_deref(),
        args.stdio.as_deref(),
        args.http.as_deref(),
        &args.headers,
    )?;
    let options = SmokeOptions {
        read_only_only: cfg.smoke.read_only_only,
        check_conformance: args.conformance || cfg.smoke.check_conformance,
    };
    let report = execute_live_smoke(&live_source, timeout_secs, options)?;
    match args.format {
        SmokeFormat::Json => println!("{}", serde_json::to_string_pretty(&report)?),
        SmokeFormat::Terminal => print!("{}", render_smoke_terminal(&report)),
    }
    if report.failed > 0 {
        return Ok(exit_codes::EXIT_RUNTIME);
    }
    if !report.conformance_findings.is_empty() {
        return Ok(exit_codes::EXIT_CONFORMANCE);
    }
    Ok(exit_codes::EXIT_OK)
}

fn list_smoke_tools(args: &SmokeArgs, cfg: &PactoxConfig, timeout_secs: u64) -> Result<i32> {
    let (snap, _) = resolve_snapshot(
        args.input.as_deref(),
        args.stdio.as_deref(),
        args.http.as_deref(),
        &args.headers,
        timeout_secs,
    )?;
    let selected: Vec<&str> = if cfg.smoke.read_only_only {
        select_safe_smoke_tools(&snap)
            .into_iter()
            .map(|tool| tool.name.as_str())
            .collect()
    } else {
        snap.tools.iter().map(|tool| tool.name.as_str()).collect()
    };
    match args.format {
        SmokeFormat::Json => println!("{}", serde_json::to_string_pretty(&selected)?),
        SmokeFormat::Terminal => {
            println!(
                "Safe read-only tools selected for smoke testing: {}",
                selected.len()
            );
            for name in selected {
                println!("  - {name}");
            }
        }
    }
    Ok(exit_codes::EXIT_OK)
}
