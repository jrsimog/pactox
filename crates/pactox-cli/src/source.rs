//! Contract source resolution, HTTP header parsing, and smoke report rendering.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use pactox_core::ContractSnapshot;
use pactox_transport::{
    CaptureTiming, HttpConfig, SmokeOptions, SmokeReport, SmokeStatus, StdioConfig,
    capture_http_snapshot, capture_http_snapshot_async, capture_stdio_snapshot,
    capture_stdio_snapshot_async, parse_http_header, parse_stdio_command,
    run_http_smoke_with_options, run_stdio_smoke_with_options, validate_http_url,
};

use crate::mcp_config::{ConfiguredServer, McpServerTransport};

/// Resolved contract input source selected by CLI flags.
pub(crate) enum LiveSource {
    Stdio(String),
    Http {
        url: String,
        headers: BTreeMap<String, String>,
    },
}

/// Parses repeated `--header "Name: Value"` arguments into a deterministic map.
pub(crate) fn parse_headers(raw_headers: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for raw in raw_headers {
        let (name, value) = parse_http_header(raw)?;
        map.insert(name, value);
    }
    Ok(map)
}

/// Resolves a contract snapshot from `--input`, `--stdio`, or `--http`.
pub(crate) fn resolve_snapshot(
    input: Option<&Path>,
    stdio: Option<&str>,
    http: Option<&str>,
    raw_headers: &[String],
    timeout_secs: u64,
) -> Result<(ContractSnapshot, Option<CaptureTiming>)> {
    let sources =
        usize::from(input.is_some()) + usize::from(stdio.is_some()) + usize::from(http.is_some());
    if sources > 1 {
        bail!("pass only one contract source: --input, --stdio, or --http");
    }
    if http.is_none() && !raw_headers.is_empty() {
        bail!("--header requires --http (or --head-http for `diff`)");
    }

    match (input, stdio, http) {
        (Some(path), None, None) => Ok((load_snapshot(path)?, None)),
        (None, Some(raw_cmd), None) => {
            let cfg = parse_stdio_command(raw_cmd, Duration::from_secs(timeout_secs))?;
            let outcome = capture_stdio_snapshot(&cfg)?;
            Ok((outcome.snapshot, Some(outcome.timing)))
        }
        (None, None, Some(url)) => {
            validate_http_url(url)?;
            let headers = parse_headers(raw_headers)?;
            let outcome = capture_http_snapshot(&HttpConfig {
                url: url.to_string(),
                headers,
                timeout: Duration::from_secs(timeout_secs),
            })?;
            Ok((outcome.snapshot, Some(outcome.timing)))
        }
        _ => bail!(
            "missing contract source: pass --input <file>, --stdio <command>, or --http <url>"
        ),
    }
}

/// Resolves a live transport source required by `smoke --execute`.
pub(crate) fn resolve_live_source(
    input: Option<&Path>,
    stdio: Option<&str>,
    http: Option<&str>,
    raw_headers: &[String],
) -> Result<LiveSource> {
    if input.is_some() {
        bail!("--execute requires a live MCP source (--stdio or --http), not --input");
    }
    if stdio.is_some() && http.is_some() {
        bail!("pass either --stdio or --http, not both");
    }
    if http.is_none() && !raw_headers.is_empty() {
        bail!("--header requires --http");
    }
    match (stdio, http) {
        (Some(cmd), None) => Ok(LiveSource::Stdio(cmd.to_string())),
        (None, Some(url)) => {
            validate_http_url(url)?;
            let headers = parse_headers(raw_headers)?;
            Ok(LiveSource::Http {
                url: url.to_string(),
                headers,
            })
        }
        _ => bail!("--execute requires --stdio <command> or --http <url>"),
    }
}

/// Runs live smoke checks and optional conformance probes against a resolved MCP server.
pub(crate) fn execute_live_smoke(
    source: &LiveSource,
    timeout_secs: u64,
    options: SmokeOptions,
) -> Result<SmokeReport> {
    let timeout = Duration::from_secs(timeout_secs);
    match source {
        LiveSource::Stdio(raw_cmd) => {
            let cfg = parse_stdio_command(raw_cmd, timeout)?;
            Ok(run_stdio_smoke_with_options(&cfg, options)?)
        }
        LiveSource::Http { url, headers } => Ok(run_http_smoke_with_options(
            &HttpConfig {
                url: url.clone(),
                headers: headers.clone(),
                timeout,
            },
            options,
        )?),
    }
}

/// Captures a live contract snapshot asynchronously from a configured MCP server entry.
pub(crate) async fn capture_configured_server_async(
    server: &ConfiguredServer,
    timeout_secs: u64,
) -> Result<ContractSnapshot> {
    let timeout = Duration::from_secs(timeout_secs);
    match &server.transport {
        McpServerTransport::Stdio { command, args, env } => {
            let outcome = capture_stdio_snapshot_async(&StdioConfig {
                command: command.clone(),
                args: args.clone(),
                env: env.clone(),
                timeout,
            })
            .await?;
            Ok(outcome.snapshot)
        }
        McpServerTransport::Http { url, headers } => {
            validate_http_url(url)?;
            let outcome = capture_http_snapshot_async(&HttpConfig {
                url: url.clone(),
                headers: headers.clone(),
                timeout,
            })
            .await?;
            Ok(outcome.snapshot)
        }
    }
}

/// Loads a JSON contract snapshot from disk, stripping an optional UTF-8 BOM.
pub(crate) fn load_snapshot(path: &Path) -> Result<ContractSnapshot> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let snap: ContractSnapshot = serde_json::from_str(trimmed)
        .with_context(|| format!("invalid JSON snapshot in {}", path.display()))?;
    Ok(snap)
}

/// Renders a live smoke report as readable terminal output.
pub(crate) fn render_smoke_terminal(report: &SmokeReport) -> String {
    let mut out = format!(
        "pactox smoke - {} | Selected: {} | Passed: {} | Skipped: {} | Failed: {}\n",
        report.server_name, report.selected, report.passed, report.skipped, report.failed
    );
    for item in &report.results {
        let label = match item.status {
            SmokeStatus::Passed => "pass",
            SmokeStatus::Skipped => "skip",
            SmokeStatus::Failed => "fail",
            _ => "other",
        };
        match &item.message {
            Some(msg) => out.push_str(&format!(
                "[{label}] {} ({}ms) - {msg}\n",
                item.tool, item.elapsed_ms
            )),
            None => out.push_str(&format!(
                "[{label}] {} ({}ms)\n",
                item.tool, item.elapsed_ms
            )),
        }
    }
    if !report.conformance_findings.is_empty() {
        out.push_str(&format!(
            "Conformance findings: {}\n",
            report.conformance_findings.len()
        ));
        for f in &report.conformance_findings {
            out.push_str(&format!(
                "[{}] {} ({}) - {}\n",
                f.severity, f.rule_id, f.target, f.message
            ));
        }
    }
    out
}
