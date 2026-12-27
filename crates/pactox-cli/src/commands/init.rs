//! Handler for `pactox init`.

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::Args;

use crate::exit_codes;
use crate::fs_atomic::write_report_file;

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

/// Arguments for `pactox init`.
#[derive(Debug, Args)]
pub(crate) struct InitArgs {
    /// Output path for the configuration file.
    #[arg(long, default_value = ".pactox.toml")]
    pub(crate) config: PathBuf,
    /// Also generate a ready-to-use `.github/workflows/pactox.yml` starter workflow.
    #[arg(long)]
    pub(crate) github_workflow: bool,
    /// Destination path for the generated GitHub Action workflow.
    #[arg(long, default_value = ".github/workflows/pactox.yml")]
    pub(crate) workflow_path: PathBuf,
}

/// Initializes a starter `.pactox.toml` configuration and optional GitHub Action workflow.
pub(crate) fn handle_init(args: InitArgs) -> Result<i32> {
    if !args.github_workflow {
        if args.config.exists() {
            bail!(
                "configuration file already exists: {}",
                args.config.display()
            );
        }
        write_report_file(&args.config, crate::config::STARTER_CONFIG)?;
        println!("Initialized {}", args.config.display());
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
    if !args.config.exists() {
        write_report_file(&args.config, crate::config::STARTER_CONFIG)?;
        println!("Initialized {}", args.config.display());
        wrote_any = true;
    } else {
        println!("Kept existing {}", args.config.display());
    }

    if !args.workflow_path.exists() {
        write_report_file(&args.workflow_path, STARTER_WORKFLOW)?;
        println!("Initialized {}", args.workflow_path.display());
        wrote_any = true;
    } else {
        println!("Kept existing {}", args.workflow_path.display());
    }

    if !wrote_any {
        bail!(
            "both {} and {} already exist",
            args.config.display(),
            args.workflow_path.display()
        );
    }

    println!();
    println!("Next steps:");
    println!(
        "  1. Update `stdio:` in {} with your MCP server command",
        args.workflow_path.display()
    );
    println!("  2. Save baseline:  pactox snapshot --stdio \"<your-mcp-cmd>\"");
    println!(
        "  3. Customize rules, providers, or token limits anytime in {}",
        args.config.display()
    );
    Ok(exit_codes::EXIT_OK)
}
