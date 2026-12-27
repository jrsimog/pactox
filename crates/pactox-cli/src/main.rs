//! Command-line interface for `pactox`.

mod config;
mod demo;
mod exit_codes;
mod lsp;
mod mcp_config;
mod mcp_server;
mod source;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use pactox_core::{
    DiffOptions, Finding, NamedSnapshot, Provider, SecurityOptions, Severity, TokenBudget,
    audit_multi_server, autofix_snapshot, check_compatibility, compute_scorecard,
    diff_snapshots_with_options, evaluate_budget, evaluate_custom_rules, find_rule,
    render_diff_json, render_html, render_json, render_markdown, render_multi_html,
    render_multi_json, render_multi_markdown, render_multi_terminal, render_sarif, render_terminal,
    scan_security_with_options,
};
use pactox_transport::{
    AiAuditConfig, AiProvider, SmokeOptions, run_ai_audit, select_safe_smoke_tools,
};

use crate::config::{load_config, load_custom_rules};
use crate::demo::run_demo_audit;
use crate::exit_codes::ExitPolicy;
use crate::mcp_config::load_mcp_config;
use crate::source::{
    capture_configured_server, execute_live_smoke, load_snapshot, render_smoke_terminal,
    resolve_live_source, resolve_snapshot,
};

const DEFAULT_TIMEOUT_SECS: u64 = 15;

const STARTER_WORKFLOW: &str = concat!(
    r#"name: MCP Contract Audit

on:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  pactox:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1

      - name: Run pactox
        uses: jrsimog/pactox@v"#,
    env!("CARGO_PKG_VERSION"),
    r#"
        with:
          stdio: './target/release/my-mcp-server mcp'
          sarif-output: pactox.sarif

      - name: Upload SARIF to Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        with:
          sarif_file: pactox.sarif
"#
);

#[derive(Debug, Parser)]
#[command(
    name = "pactox",
    version,
    about = "All-in-one contract, multi-LLM compatibility, token budget, and security auditor for MCP servers"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a starter `.pactox.toml` configuration and optional GitHub Action workflow.
    Init {
        /// Output path for the configuration file.
        #[arg(long, default_value = ".pactox.toml")]
        config: PathBuf,
        /// Also generate a ready-to-use `.github/workflows/pactox.yml` starter workflow.
        #[arg(long)]
        github_workflow: bool,
        /// Destination path for the generated GitHub Action workflow.
        #[arg(long, default_value = ".github/workflows/pactox.yml")]
        workflow_path: PathBuf,
    },
    /// Capture an MCP server contract snapshot into a lockfile from JSON, live `stdio`, or HTTP/SSE.
    Snapshot {
        /// Path to an existing JSON snapshot to canonicalize.
        #[arg(long)]
        input: Option<PathBuf>,
        /// Command string to launch a live MCP server over `stdio`.
        #[arg(long)]
        stdio: Option<String>,
        /// Streamable HTTP or legacy SSE MCP endpoint URL.
        #[arg(long)]
        http: Option<String>,
        /// Optional HTTP header in `Name: Value` format (repeatable).
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
        /// Per-request timeout in seconds for live capture.
        #[arg(long)]
        timeout: Option<u64>,
        /// Destination lockfile path (defaults to `lockfile` from `.pactox.toml`).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Optional path to a `.pactox.toml` configuration file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Compare a base and head contract snapshot and infer the SemVer bump.
    Diff {
        /// Base contract snapshot path (defaults to `lockfile` from `.pactox.toml`).
        #[arg(long)]
        base: Option<PathBuf>,
        /// Head contract snapshot path.
        #[arg(long)]
        head: Option<PathBuf>,
        /// Command string to capture the head contract live over `stdio`.
        #[arg(long)]
        head_stdio: Option<String>,
        /// Streamable HTTP or legacy SSE MCP endpoint URL for the head contract.
        #[arg(long)]
        head_http: Option<String>,
        /// Optional HTTP header in `Name: Value` format (repeatable).
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
        /// Per-request timeout in seconds for live capture.
        #[arg(long)]
        timeout: Option<u64>,
        /// Optional path to a `.pactox.toml` configuration file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Minimum severity for security findings to fail CI.
        #[arg(long)]
        fail_on: Option<Severity>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,
    },
    /// Validate tool schemas against configured client compatibility profiles.
    Compat {
        /// Contract snapshot JSON file.
        #[arg(long)]
        input: Option<PathBuf>,
        /// Command string to capture the contract live over `stdio`.
        #[arg(long)]
        stdio: Option<String>,
        /// Streamable HTTP or legacy SSE MCP endpoint URL.
        #[arg(long)]
        http: Option<String>,
        /// Optional HTTP header in `Name: Value` format (repeatable).
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
        /// Per-request timeout in seconds for live capture.
        #[arg(long)]
        timeout: Option<u64>,
        /// Comma-separated compatibility profiles (e.g. `claude,gemini,openai-strict`).
        #[arg(long, value_delimiter = ',')]
        providers: Option<Vec<Provider>>,
        /// Fail CI on compatibility warnings below `high`.
        #[arg(long)]
        fail_on_warning: bool,
        /// Optional path to a `.pactox.toml` configuration file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,
    },
    /// Run the full all-in-one audit: diff, compat, token budget, security, and scorecard.
    Check(Box<CheckArgs>),
    /// Audit every enabled MCP server declared in a client config file and detect tool shadowing.
    Scan {
        /// Path to an MCP client JSON config (`.mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`).
        #[arg(long)]
        mcp_config: PathBuf,
        /// Per-request timeout in seconds for each server capture.
        #[arg(long)]
        timeout: Option<u64>,
        /// Optional path to a `.pactox.toml` configuration file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Comma-separated compatibility profiles overriding `.pactox.toml`.
        #[arg(long, value_delimiter = ',')]
        providers: Option<Vec<Provider>>,
        /// Minimum severity for security and annotation findings to fail CI.
        #[arg(long)]
        fail_on: Option<Severity>,
        /// Optional path to a custom declarative rules TOML file (`[[rules]]`).
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Optional path to additionally write a SARIF 2.1.0 report in the same pass.
        #[arg(long)]
        sarif_out: Option<PathBuf>,
        /// Optional path to additionally write a Markdown summary in the same pass.
        #[arg(long)]
        markdown_out: Option<PathBuf>,
        /// Optional path to additionally write an offline interactive HTML dashboard.
        #[arg(long)]
        html_out: Option<PathBuf>,
        /// Output format written to stdout.
        #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,
    },
    /// Apply safe deterministic autofixes to an MCP contract snapshot JSON file.
    Fix {
        /// Contract snapshot JSON file to repair.
        #[arg(long)]
        input: PathBuf,
        /// Optional output path for the repaired canonical snapshot JSON.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Rewrite `--input` in place when repairs are applied.
        #[arg(long)]
        write: bool,
        /// Preview planned repairs without writing files.
        #[arg(long)]
        dry_run: bool,
        /// Comma-separated compatibility profiles guiding schema fixes.
        #[arg(long, value_delimiter = ',')]
        providers: Option<Vec<Provider>>,
        /// Optional path to a `.pactox.toml` configuration file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// List or execute safe read-only smoke tests against an MCP server.
    Smoke {
        /// Contract snapshot JSON file.
        #[arg(long)]
        input: Option<PathBuf>,
        /// Command string to capture the contract live over `stdio`.
        #[arg(long)]
        stdio: Option<String>,
        /// Streamable HTTP or legacy SSE MCP endpoint URL.
        #[arg(long)]
        http: Option<String>,
        /// Optional HTTP header in `Name: Value` format (repeatable).
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
        /// Execute eligible tools live via `tools/call` instead of only listing them.
        #[arg(long)]
        execute: bool,
        /// Run safe runtime conformance probes (`PX-CONF-001..006`) during `--execute`.
        #[arg(long)]
        conformance: bool,
        /// Per-request timeout in seconds for live smoke capture and execution.
        #[arg(long)]
        timeout: Option<u64>,
        /// Optional path to a `.pactox.toml` configuration file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Output format for smoke results.
        #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,
    },
    /// Run a read-only MCP `stdio` server exposing `pactox` audit tools.
    Mcp,
    /// Run a Language Server Protocol (`stdio`) server for IDE diagnostics, hover, and quick-fixes.
    Lsp,
    /// Run a zero-configuration offline demonstration scorecard in under one second.
    Demo {
        /// Output format written to stdout.
        #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,
    },
    /// Explain a built-in rule ID, rationale, and remediation guidance.
    Explain {
        /// Rule code such as `PX-CMP-001`.
        rule_id: String,
    },
}

#[derive(Debug, Args)]
struct CheckArgs {
    /// Head contract snapshot JSON file.
    #[arg(long)]
    input: Option<PathBuf>,
    /// Command string to capture the head contract live over `stdio`.
    #[arg(long)]
    stdio: Option<String>,
    /// Streamable HTTP or legacy SSE MCP endpoint URL.
    #[arg(long)]
    http: Option<String>,
    /// Optional HTTP header in `Name: Value` format (repeatable).
    #[arg(short = 'H', long = "header")]
    headers: Vec<String>,
    /// Per-request timeout in seconds for live capture.
    #[arg(long)]
    timeout: Option<u64>,
    /// Optional baseline contract snapshot JSON file for diff and delta checks.
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Optional path to a `.pactox.toml` configuration file.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Comma-separated compatibility profiles overriding `.pactox.toml`.
    #[arg(long, value_delimiter = ',')]
    providers: Option<Vec<Provider>>,
    /// Maximum allowed total catalog tokens overriding `.pactox.toml`.
    #[arg(long)]
    max_tokens: Option<usize>,
    /// Maximum allowed token delta against baseline overriding `.pactox.toml`.
    #[arg(long)]
    max_delta: Option<isize>,
    /// Minimum severity for security and annotation findings to fail CI.
    #[arg(long)]
    fail_on: Option<Severity>,
    /// Suppress compatibility and security findings already present in baseline.
    #[arg(long)]
    baseline_mode: bool,
    /// Optional path to a custom declarative rules TOML file (`[[rules]]`).
    #[arg(long)]
    rules: Option<PathBuf>,
    /// Optional path to additionally write a SARIF 2.1.0 report in the same pass.
    #[arg(long)]
    sarif_out: Option<PathBuf>,
    /// Optional path to additionally write a Markdown summary in the same pass.
    #[arg(long)]
    markdown_out: Option<PathBuf>,
    /// Optional path to additionally write an offline interactive HTML dashboard.
    #[arg(long)]
    html_out: Option<PathBuf>,
    /// Enable opt-in BYOK semantic AI audit (`PX-AI-001`, `PX-AI-002`).
    #[arg(long)]
    ai_audit: bool,
    /// BYOK AI provider (`openai`, `anthropic`, `gemini`, `openai-compatible`).
    #[arg(long, default_value = "openai")]
    ai_provider: String,
    /// Optional model override for `--ai-audit`.
    #[arg(long)]
    ai_model: Option<String>,
    /// Optional base URL override for `--ai-audit` (for example Ollama).
    #[arg(long)]
    ai_base_url: Option<String>,
    /// Output format written to stdout.
    #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
    format: OutputFormat,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Terminal,
    Markdown,
    Json,
    Sarif,
    Html,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => {
            let byte = u8::try_from(code).unwrap_or(2);
            ExitCode::from(byte)
        }
        Err(err) => {
            eprintln!("pactox error: {err:#}");
            ExitCode::from(exit_codes::EXIT_RUNTIME as u8)
        }
    }
}

fn run(cli: Cli) -> Result<i32> {
    match cli.command {
        Commands::Init {
            config,
            github_workflow,
            workflow_path,
        } => handle_init(&config, github_workflow, &workflow_path),
        Commands::Snapshot {
            input,
            stdio,
            http,
            headers,
            timeout,
            output,
            config,
        } => {
            let cfg = load_config(config.as_deref())?;
            let target_output = output.unwrap_or_else(|| PathBuf::from(&cfg.lockfile));
            let timeout_secs = timeout.unwrap_or(DEFAULT_TIMEOUT_SECS);
            let (raw_snap, timing) = resolve_snapshot(
                input.as_deref(),
                stdio.as_deref(),
                http.as_deref(),
                &headers,
                timeout_secs,
            )?;
            let snap = raw_snap.canonicalized();
            let digest = snap.compute_digest()?;
            let encoded = serde_json::to_string_pretty(&snap)?;
            write_report_file(&target_output, &encoded)?;
            println!(
                "Wrote canonical snapshot to {} (sha256: {digest})",
                target_output.display()
            );
            if let Some(t) = timing {
                println!(
                    "Capture timing: initialize {}ms, tools/list {}ms",
                    t.initialize_ms, t.tools_list_ms
                );
            }
            Ok(exit_codes::EXIT_OK)
        }
        Commands::Diff {
            base,
            head,
            head_stdio,
            head_http,
            headers,
            timeout,
            config,
            fail_on,
            format,
        } => {
            let cfg = load_config(config.as_deref())?;
            let base_path = base.unwrap_or_else(|| PathBuf::from(&cfg.lockfile));
            let base_snap = load_snapshot(&base_path)?;
            let timeout_secs = timeout.unwrap_or(DEFAULT_TIMEOUT_SECS);
            let (head_snap, timing) = resolve_snapshot(
                head.as_deref(),
                head_stdio.as_deref(),
                head_http.as_deref(),
                &headers,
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
            let artifact_uri = match head.as_deref() {
                Some(path) => normalize_sarif_uri(path),
                None => cfg.lockfile.clone(),
            };
            let rendered = match format {
                OutputFormat::Json => render_diff_json(&diff, scorecard, &tokens)?,
                _ => render_output(
                    format,
                    &head_snap.server.name,
                    scorecard,
                    &tokens,
                    &diff.findings,
                    &artifact_uri,
                )?,
            };
            print!("{rendered}");
            if matches!(format, OutputFormat::Terminal) {
                if let Some(t) = timing {
                    println!(
                        "Capture timing: initialize {}ms, tools/list {}ms",
                        t.initialize_ms, t.tools_list_ms
                    );
                }
                println!("Recommended SemVer bump: {}", diff.semver_bump);
            }
            let policy = ExitPolicy {
                fail_on_breaking: cfg.diff.fail_on_breaking,
                compat_fail_on_warning: cfg.compat.fail_on_warning,
                security_fail_on: fail_on.unwrap_or(cfg.security.fail_on),
            };
            Ok(exit_codes::exit_code_for_findings(&diff.findings, &policy))
        }
        Commands::Compat {
            input,
            stdio,
            http,
            headers,
            timeout,
            providers,
            fail_on_warning,
            config,
            format,
        } => {
            let cfg = load_config(config.as_deref())?;
            let active_providers = providers.unwrap_or(cfg.compat.providers);
            let timeout_secs = timeout.unwrap_or(DEFAULT_TIMEOUT_SECS);
            let (snap, timing) = resolve_snapshot(
                input.as_deref(),
                stdio.as_deref(),
                http.as_deref(),
                &headers,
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
            let artifact_uri = match input.as_deref() {
                Some(path) => normalize_sarif_uri(path),
                None => cfg.lockfile.clone(),
            };
            let rendered = render_output(
                format,
                &snap.server.name,
                scorecard,
                &tokens,
                &findings,
                &artifact_uri,
            )?;
            print!("{rendered}");
            if matches!(format, OutputFormat::Terminal)
                && let Some(t) = timing
            {
                println!(
                    "Capture timing: initialize {}ms, tools/list {}ms",
                    t.initialize_ms, t.tools_list_ms
                );
            }
            let policy = ExitPolicy {
                fail_on_breaking: cfg.diff.fail_on_breaking,
                compat_fail_on_warning: fail_on_warning || cfg.compat.fail_on_warning,
                security_fail_on: cfg.security.fail_on,
            };
            Ok(exit_codes::exit_code_for_findings(&findings, &policy))
        }
        Commands::Check(boxed) => {
            let CheckArgs {
                input,
                stdio,
                http,
                headers,
                timeout,
                baseline,
                config,
                providers,
                max_tokens,
                max_delta,
                fail_on,
                baseline_mode,
                rules,
                sarif_out,
                markdown_out,
                html_out,
                ai_audit,
                ai_provider,
                ai_model,
                ai_base_url,
                format,
            } = *boxed;
            let cfg = load_config(config.as_deref())?;
            let timeout_secs = timeout.unwrap_or(DEFAULT_TIMEOUT_SECS);
            let (head, timing) = resolve_snapshot(
                input.as_deref(),
                stdio.as_deref(),
                http.as_deref(),
                &headers,
                timeout_secs,
            )?;
            let base = match baseline {
                Some(path) => Some(load_snapshot(&path)?),
                None => None,
            };

            let active_providers = providers.unwrap_or(cfg.compat.providers);
            let sec_opts = SecurityOptions {
                unicode_scan: cfg.security.unicode_scan,
                ansi_scan: cfg.security.ansi_scan,
                annotation_audit: cfg.security.annotation_audit,
                prompt_injection_scan: cfg.security.prompt_injection_scan,
            };
            let diff_opts = DiffOptions {
                detect_description_drift: cfg.diff.detect_description_drift,
            };
            let budget = TokenBudget {
                max_total: max_tokens.unwrap_or(cfg.tokens.max_total),
                max_delta: max_delta.unwrap_or(cfg.tokens.max_delta),
                warn_per_tool: cfg.tokens.warn_per_tool,
            };
            let use_baseline_mode = baseline_mode || cfg.diff.baseline_mode;
            let custom_rules_path = rules.or_else(|| cfg.security.rules_file.map(PathBuf::from));
            let custom_rule_set = match &custom_rules_path {
                Some(path) => Some(load_custom_rules(path)?),
                None => None,
            };

            let mut findings = Vec::new();
            if let Some(base_snap) = &base {
                let diff = diff_snapshots_with_options(base_snap, &head, &diff_opts);
                findings.extend(diff.findings);
            }

            let mut static_findings = check_compatibility(&head, &active_providers);
            static_findings.extend(scan_security_with_options(&head, &sec_opts));
            if let Some(rule_set) = &custom_rule_set {
                static_findings.extend(evaluate_custom_rules(&head, rule_set));
            }

            if use_baseline_mode && let Some(base_snap) = &base {
                let mut base_static = check_compatibility(base_snap, &active_providers);
                base_static.extend(scan_security_with_options(base_snap, &sec_opts));
                if let Some(rule_set) = &custom_rule_set {
                    base_static.extend(evaluate_custom_rules(base_snap, rule_set));
                }
                let existing: BTreeSet<(String, String, String)> = base_static
                    .into_iter()
                    .map(|f| (f.rule_id.0, f.target, f.message))
                    .collect();
                static_findings.retain(|f| {
                    !existing.contains(&(f.rule_id.0.clone(), f.target.clone(), f.message.clone()))
                });
            }

            findings.extend(static_findings);
            if ai_audit {
                let ai_cfg = resolve_ai_config(
                    &ai_provider,
                    ai_model.as_deref(),
                    ai_base_url.as_deref(),
                    timeout_secs,
                )?;
                if use_baseline_mode && let Some(base_snap) = &base {
                    let changed = changed_tool_names(&head, base_snap);
                    if !changed.is_empty() && !head.tools.is_empty() {
                        let ai_findings = run_ai_audit(&head, &ai_cfg)?;
                        findings.extend(ai_findings.into_iter().filter(|f| {
                            f.target == "server:ai"
                                || f.target
                                    .strip_prefix("tool:")
                                    .is_some_and(|name| changed.contains(name))
                                || changed.iter().any(|name| f.message.contains(name.as_str()))
                        }));
                    }
                } else if !head.tools.is_empty() {
                    findings.extend(run_ai_audit(&head, &ai_cfg)?);
                }
            }

            let tokens = evaluate_budget(&head, base.as_ref(), &budget);
            findings.extend(tokens.findings.clone());

            let scorecard = compute_scorecard(&findings);
            let artifact_uri = match input.as_deref() {
                Some(path) => normalize_sarif_uri(path),
                None => cfg.lockfile.clone(),
            };

            if let Some(sarif_path) = sarif_out {
                let sarif_payload = render_sarif(&findings, &artifact_uri)?;
                write_report_file(&sarif_path, &sarif_payload)?;
            }
            if let Some(md_path) = markdown_out {
                let md_payload = render_markdown(&head.server.name, scorecard, &tokens, &findings);
                write_report_file(&md_path, &md_payload)?;
            }
            if let Some(html_path) = html_out {
                let html_payload = render_html(&head.server.name, scorecard, &tokens, &findings);
                write_report_file(&html_path, &html_payload)?;
            }

            let rendered = render_output(
                format,
                &head.server.name,
                scorecard,
                &tokens,
                &findings,
                &artifact_uri,
            )?;
            print!("{rendered}");
            if matches!(format, OutputFormat::Terminal)
                && let Some(t) = timing
            {
                println!(
                    "Capture timing: initialize {}ms, tools/list {}ms",
                    t.initialize_ms, t.tools_list_ms
                );
            }

            let policy = ExitPolicy {
                fail_on_breaking: cfg.diff.fail_on_breaking,
                compat_fail_on_warning: cfg.compat.fail_on_warning,
                security_fail_on: fail_on.unwrap_or(cfg.security.fail_on),
            };
            Ok(exit_codes::exit_code_for_findings(&findings, &policy))
        }
        Commands::Scan {
            mcp_config,
            timeout,
            config,
            providers,
            fail_on,
            rules,
            sarif_out,
            markdown_out,
            html_out,
            format,
        } => {
            let cfg = load_config(config.as_deref())?;
            let timeout_secs = timeout.unwrap_or(DEFAULT_TIMEOUT_SECS);
            let entries = load_mcp_config(&mcp_config)?;
            if entries.is_empty() {
                bail!("no enabled MCP servers found in {}", mcp_config.display());
            }
            let mut snapshots = Vec::with_capacity(entries.len());
            let mut failed_captures: Vec<(String, String)> = Vec::new();
            for entry in &entries {
                match capture_configured_server(entry, timeout_secs) {
                    Ok(snapshot) => snapshots.push(NamedSnapshot {
                        server_id: entry.id.clone(),
                        snapshot,
                    }),
                    Err(err) => {
                        failed_captures.push((entry.id.clone(), format!("{err:#}")));
                    }
                }
            }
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
            let active_providers = providers.unwrap_or(cfg.compat.providers);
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
            let custom_rules_path = rules.or_else(|| cfg.security.rules_file.map(PathBuf::from));
            let custom_rule_set = match &custom_rules_path {
                Some(path) => Some(load_custom_rules(path)?),
                None => None,
            };
            let mut report = audit_multi_server(&snapshots, &active_providers, &budget, &sec_opts);
            if let Some(rule_set) = &custom_rule_set {
                for (summary, named) in report.servers.iter_mut().zip(&snapshots) {
                    summary
                        .findings
                        .extend(evaluate_custom_rules(&named.snapshot, rule_set));
                    summary.scorecard = compute_scorecard(&summary.findings);
                }
                report.overall_scorecard = compute_scorecard(&report.all_findings());
            }
            let all_findings = report.all_findings();
            let artifact_uri = normalize_sarif_uri(&mcp_config);

            if let Some(sarif_path) = sarif_out {
                let sarif_payload = render_sarif(&all_findings, &artifact_uri)?;
                write_report_file(&sarif_path, &sarif_payload)?;
            }
            if let Some(md_path) = markdown_out {
                let md_payload = render_multi_markdown(&report);
                write_report_file(&md_path, &md_payload)?;
            }
            if let Some(html_path) = html_out {
                let html_payload = render_multi_html(&report);
                write_report_file(&html_path, &html_payload)?;
            }

            let rendered = match format {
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
                security_fail_on: fail_on.unwrap_or(cfg.security.fail_on),
            };
            Ok(exit_codes::exit_code_for_findings(&all_findings, &policy))
        }
        Commands::Fix {
            input,
            output,
            write,
            dry_run,
            providers,
            config,
        } => {
            if write && output.is_some() {
                bail!("pass either --write or --output, not both");
            }
            let cfg = load_config(config.as_deref())?;
            let snap = load_snapshot(&input)?;
            let active_providers = providers.unwrap_or(cfg.compat.providers);
            let report = autofix_snapshot(&snap, &active_providers);
            let encoded = format!("{}\n", serde_json::to_string_pretty(&report.snapshot)?);

            if dry_run {
                println!(
                    "Dry run: {} fix(es) would be applied to {}",
                    report.fixes.len(),
                    input.display()
                );
                for fix in &report.fixes {
                    println!("  [{}] ({}) - {}", fix.rule_id, fix.target, fix.description);
                }
                return Ok(exit_codes::EXIT_OK);
            }

            if let Some(dest) = output {
                write_report_file_atomic(&dest, &encoded)?;
                println!(
                    "Applied {} fix(es) and wrote {}",
                    report.fixes.len(),
                    dest.display()
                );
            } else if write {
                if report.fixes.is_empty() {
                    println!("No fixes needed for {}", input.display());
                } else {
                    write_report_file_atomic(&input, &encoded)?;
                    println!(
                        "Applied {} fix(es) in place to {}",
                        report.fixes.len(),
                        input.display()
                    );
                }
            } else {
                print!("{encoded}");
            }
            Ok(exit_codes::EXIT_OK)
        }
        Commands::Smoke {
            input,
            stdio,
            http,
            headers,
            execute,
            conformance,
            timeout,
            config,
            format,
        } => {
            if !matches!(format, OutputFormat::Terminal | OutputFormat::Json) {
                if execute {
                    bail!("`smoke --execute` supports --format terminal or --format json");
                }
                bail!("`smoke` supports --format terminal or --format json");
            }
            let cfg = load_config(config.as_deref())?;
            let timeout_secs = timeout.unwrap_or(cfg.smoke.timeout_seconds);
            if execute {
                let live_source = resolve_live_source(
                    input.as_deref(),
                    stdio.as_deref(),
                    http.as_deref(),
                    &headers,
                )?;
                let options = SmokeOptions {
                    read_only_only: cfg.smoke.read_only_only,
                    check_conformance: conformance || cfg.smoke.check_conformance,
                };
                let report = execute_live_smoke(&live_source, timeout_secs, options)?;
                match format {
                    OutputFormat::Json => {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    }
                    OutputFormat::Terminal => {
                        print!("{}", render_smoke_terminal(&report));
                    }
                    _ => bail!("`smoke --execute` supports --format terminal or --format json"),
                }
                if report.failed > 0 {
                    return Ok(exit_codes::EXIT_RUNTIME);
                }
                if !report.conformance_findings.is_empty() {
                    return Ok(exit_codes::EXIT_CONFORMANCE);
                }
                return Ok(exit_codes::EXIT_OK);
            }
            if conformance {
                bail!("--conformance requires --execute");
            }

            let (snap, _) = resolve_snapshot(
                input.as_deref(),
                stdio.as_deref(),
                http.as_deref(),
                &headers,
                timeout_secs,
            )?;
            let selected: Vec<&str> = if cfg.smoke.read_only_only {
                select_safe_smoke_tools(&snap)
                    .into_iter()
                    .map(|t| t.name.as_str())
                    .collect()
            } else {
                snap.tools.iter().map(|t| t.name.as_str()).collect()
            };
            match format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&selected)?);
                }
                OutputFormat::Terminal => {
                    println!(
                        "Safe read-only tools selected for smoke testing: {}",
                        selected.len()
                    );
                    for name in selected {
                        println!("  - {name}");
                    }
                }
                _ => bail!("`smoke` supports --format terminal or --format json"),
            }
            Ok(exit_codes::EXIT_OK)
        }
        Commands::Mcp => {
            mcp_server::run_stdio_server()?;
            Ok(exit_codes::EXIT_OK)
        }
        Commands::Lsp => lsp::run_lsp_server(),
        Commands::Demo { format } => {
            let outcome = run_demo_audit();
            let rendered = render_output(
                format,
                &outcome.server_name,
                outcome.scorecard,
                &outcome.tokens,
                &outcome.findings,
                "demo-mcp.lock.json",
            )?;
            print!("{rendered}");
            Ok(exit_codes::EXIT_OK)
        }
        Commands::Explain { rule_id } => {
            let Some(spec) = find_rule(&rule_id) else {
                bail!("unknown rule ID `{rule_id}`");
            };
            println!("{} ({}, {})", spec.id, spec.category, spec.severity);
            println!("Title:       {}", spec.title);
            println!("Rationale:   {}", spec.rationale);
            println!("Remediation: {}", spec.remediation);
            Ok(exit_codes::EXIT_OK)
        }
    }
}

fn handle_init(config: &Path, github_workflow: bool, workflow_path: &Path) -> Result<i32> {
    if !github_workflow {
        if config.exists() {
            bail!("configuration file already exists: {}", config.display());
        }
        write_report_file(config, crate::config::STARTER_CONFIG)?;
        println!("Initialized {}", config.display());
        println!();
        println!("Next steps:");
        println!("  1. Save baseline:  pactox snapshot --stdio \"<your-mcp-cmd>\"");
        println!(
            "  2. Audit locally:  pactox check --stdio \"<your-mcp-cmd>\" --baseline mcp.lock.json"
        );
        println!("  3. Add CI check:   pactox init --github-workflow");
        return Ok(exit_codes::EXIT_OK);
    }

    let mut wrote_any = false;
    if !config.exists() {
        write_report_file(config, crate::config::STARTER_CONFIG)?;
        println!("Initialized {}", config.display());
        wrote_any = true;
    } else {
        println!("Kept existing {}", config.display());
    }

    if !workflow_path.exists() {
        write_report_file(workflow_path, STARTER_WORKFLOW)?;
        println!("Initialized {}", workflow_path.display());
        wrote_any = true;
    } else {
        println!("Kept existing {}", workflow_path.display());
    }

    if !wrote_any {
        bail!(
            "both {} and {} already exist",
            config.display(),
            workflow_path.display()
        );
    }

    println!();
    println!("Next steps:");
    println!(
        "  1. Update `stdio:` in {} with your MCP server command",
        workflow_path.display()
    );
    println!("  2. Save baseline:  pactox snapshot --stdio \"<your-mcp-cmd>\"");
    println!(
        "  3. Customize rules, providers, or token limits anytime in {}",
        config.display()
    );
    Ok(exit_codes::EXIT_OK)
}

fn changed_tool_names(
    head: &pactox_core::ContractSnapshot,
    base: &pactox_core::ContractSnapshot,
) -> BTreeSet<String> {
    let base_by_name: std::collections::BTreeMap<&str, &pactox_core::ToolContract> =
        base.tools.iter().map(|t| (t.name.as_str(), t)).collect();
    head.tools
        .iter()
        .filter(|tool| base_by_name.get(tool.name.as_str()) != Some(tool))
        .map(|tool| tool.name.clone())
        .collect()
}

fn write_report_file_atomic(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("pactox.out");
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());

    let mut chosen_tmp = None;
    let mut created_file = None;
    for attempt in 0u32..16 {
        let candidate =
            path.with_file_name(format!(".{file_name}.pactox.tmp.{pid}.{nanos}.{attempt}"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                chosen_tmp = Some(candidate);
                created_file = Some(file);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to create temp file {}", candidate.display())
                });
            }
        }
    }
    let (Some(tmp_path), Some(mut file)) = (chosen_tmp, created_file) else {
        bail!("failed to allocate unique temp file for {}", path.display());
    };
    if let Err(err) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.flush())
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("failed to write {}", tmp_path.display()));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("failed to replace {}", path.display()));
    }
    Ok(())
}

fn write_report_file(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    fs::write(path, content).with_context(|| format!("failed to write {}", path.display()))
}

fn normalize_sarif_uri(path: &Path) -> String {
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

fn resolve_ai_config(
    raw_provider: &str,
    model_override: Option<&str>,
    base_url_override: Option<&str>,
    timeout_secs: u64,
) -> Result<AiAuditConfig> {
    let provider: AiProvider = raw_provider.parse()?;
    let api_key = std::env::var("PACTOX_AI_API_KEY")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var(provider.api_key_env_var())
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .unwrap_or_default();
    if api_key.is_empty() && provider != AiProvider::OpenAiCompatible {
        bail!(
            "--ai-audit requires PACTOX_AI_API_KEY or {} for provider `{provider}`",
            provider.api_key_env_var()
        );
    }
    Ok(AiAuditConfig {
        provider,
        api_key,
        model: model_override
            .unwrap_or_else(|| provider.default_model())
            .to_string(),
        base_url: base_url_override
            .unwrap_or_else(|| provider.default_base_url())
            .to_string(),
        timeout: Duration::from_secs(timeout_secs),
    })
}

fn render_output(
    format: OutputFormat,
    server_name: &str,
    scorecard: pactox_core::Scorecard,
    tokens: &pactox_core::TokenReport,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_explain_command() {
        let parsed = Cli::try_parse_from(["pactox", "explain", "PX-CMP-001"]).unwrap();
        assert!(matches!(parsed.command, Commands::Explain { .. }));
    }

    #[test]
    fn exit_policy_respects_security_threshold_and_precedence() {
        let low_ann = find_rule("PX-ANN-002").unwrap();
        let findings = vec![Finding::from_spec(low_ann, "tool:send_mail", "missing")];
        assert_eq!(
            exit_codes::exit_code_for_findings(&findings, &ExitPolicy::default()),
            exit_codes::EXIT_OK
        );
        assert_eq!(
            exit_codes::exit_code_for_findings(
                &findings,
                &ExitPolicy {
                    security_fail_on: Severity::Low,
                    ..ExitPolicy::default()
                }
            ),
            exit_codes::EXIT_SECURITY
        );

        let sec = find_rule("PX-SEC-001").unwrap();
        let brk = find_rule("PX-BRK-001").unwrap();
        let mixed = vec![
            Finding::from_spec(brk, "tool:a", "removed"),
            Finding::from_spec(sec, "tool:b", "unicode"),
        ];
        assert_eq!(
            exit_codes::exit_code_for_findings(&mixed, &ExitPolicy::default()),
            exit_codes::EXIT_SECURITY
        );
    }
}
