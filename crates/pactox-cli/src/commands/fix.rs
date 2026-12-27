//! Handler for `pactox fix`.

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::Args;
use pactox_core::{Provider, autofix_snapshot};

use crate::config::load_config;
use crate::exit_codes;
use crate::fs_atomic::write_file_atomic;
use crate::source::load_snapshot;

/// Arguments for `pactox fix`.
#[derive(Debug, Args)]
pub(crate) struct FixArgs {
    /// Contract snapshot JSON file to repair.
    #[arg(long)]
    pub(crate) input: PathBuf,
    /// Optional output path for the repaired canonical snapshot JSON.
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
    /// Rewrite `--input` in place when repairs are applied.
    #[arg(long)]
    pub(crate) write: bool,
    /// Preview planned repairs without writing files.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Comma-separated compatibility profiles guiding schema fixes.
    #[arg(long, value_delimiter = ',')]
    pub(crate) providers: Option<Vec<Provider>>,
    /// Optional path to a `.pactox.toml` configuration file.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
}

/// Applies deterministic autofixes to an MCP contract snapshot JSON file.
pub(crate) fn handle_fix(args: FixArgs) -> Result<i32> {
    if args.write && args.output.is_some() {
        bail!("pass either --write or --output, not both");
    }
    let cfg = load_config(args.config.as_deref())?;
    let snap = load_snapshot(&args.input)?;
    let active_providers = args.providers.unwrap_or(cfg.compat.providers);
    let report = autofix_snapshot(&snap, &active_providers);
    let encoded = format!("{}\n", serde_json::to_string_pretty(&report.snapshot)?);

    if args.dry_run {
        println!(
            "Dry run: {} fix(es) would be applied to {}",
            report.fixes.len(),
            args.input.display()
        );
        for fix in &report.fixes {
            println!("  [{}] ({}) - {}", fix.rule_id, fix.target, fix.description);
        }
        return Ok(exit_codes::EXIT_OK);
    }

    if let Some(dest) = args.output {
        write_file_atomic(&dest, &encoded)?;
        println!(
            "Applied {} fix(es) and wrote {}",
            report.fixes.len(),
            dest.display()
        );
    } else if args.write {
        if report.fixes.is_empty() {
            println!("No fixes needed for {}", args.input.display());
        } else {
            write_file_atomic(&args.input, &encoded)?;
            println!(
                "Applied {} fix(es) in place to {}",
                report.fixes.len(),
                args.input.display()
            );
        }
    } else {
        print!("{encoded}");
    }
    Ok(exit_codes::EXIT_OK)
}
