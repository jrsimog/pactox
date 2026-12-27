//! Command-line interface for `pactox`.

mod commands;
mod config;
mod demo;
mod exit_codes;
mod fs_atomic;
mod lsp;
mod mcp_config;
mod mcp_server;
mod source;

use std::process::ExitCode;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use pactox_core::find_rule;

use crate::commands::check::{CheckArgs, handle_check};
use crate::commands::compat::{CompatArgs, handle_compat};
use crate::commands::diff::{DiffArgs, handle_diff};
use crate::commands::fix::{FixArgs, handle_fix};
use crate::commands::init::{InitArgs, handle_init};
use crate::commands::scan::{ScanArgs, handle_scan};
use crate::commands::smoke::{SmokeArgs, handle_smoke};
use crate::commands::{OutputFormat, SnapshotArgs, handle_snapshot, render_output};
use crate::demo::run_demo_audit;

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
    Init(InitArgs),
    /// Capture an MCP server contract snapshot into a lockfile from JSON, live `stdio`, or HTTP/SSE.
    Snapshot(SnapshotArgs),
    /// Compare a base and head contract snapshot and infer the SemVer bump.
    Diff(DiffArgs),
    /// Validate tool schemas against configured client compatibility profiles.
    Compat(CompatArgs),
    /// Run the full all-in-one audit: diff, compat, token budget, security, and scorecard.
    Check(Box<CheckArgs>),
    /// Audit every enabled MCP server declared in a client config file and detect tool shadowing.
    Scan(ScanArgs),
    /// Apply safe deterministic autofixes to an MCP contract snapshot JSON file.
    Fix(FixArgs),
    /// List or execute safe read-only smoke tests against an MCP server.
    Smoke(SmokeArgs),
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
        Commands::Init(args) => handle_init(args),
        Commands::Snapshot(args) => handle_snapshot(args),
        Commands::Diff(args) => handle_diff(args),
        Commands::Compat(args) => handle_compat(args),
        Commands::Check(boxed) => handle_check(*boxed),
        Commands::Scan(args) => handle_scan(args),
        Commands::Fix(args) => handle_fix(args),
        Commands::Smoke(args) => handle_smoke(args),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit_codes::ExitPolicy;
    use pactox_core::{Finding, Severity};

    #[test]
    fn cli_parses_explain_command() {
        let parsed = Cli::try_parse_from(["pactox", "explain", "PX-CMP-001"]).unwrap();
        assert!(matches!(parsed.command, Commands::Explain { .. }));
    }

    #[test]
    fn smoke_format_accepts_terminal_and_json_only() {
        assert!(Cli::try_parse_from(["pactox", "smoke", "--format", "terminal"]).is_ok());
        assert!(Cli::try_parse_from(["pactox", "smoke", "--format", "json"]).is_ok());
        assert!(Cli::try_parse_from(["pactox", "smoke", "--format", "sarif"]).is_err());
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
