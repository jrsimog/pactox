//! Handler for `pactox check`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, bail};
use clap::Args;
use pactox_core::{
    ContractSnapshot, CustomRuleSet, DiffOptions, Finding, Provider, Scorecard, SecurityOptions,
    Severity, TokenBudget, TokenReport, ToolContract, check_compatibility, compute_scorecard,
    diff_snapshots_with_options, evaluate_budget, evaluate_custom_rules, render_html,
    render_markdown, render_sarif, scan_security_with_options,
};
use pactox_transport::{AiAuditConfig, AiProvider, run_ai_audit};

use crate::commands::{
    DEFAULT_TIMEOUT_SECS, OutputFormat, normalize_sarif_uri, print_capture_timing, render_output,
};
use crate::config::{PactoxConfig, load_config, load_custom_rules};
use crate::exit_codes::{self, ExitPolicy};
use crate::fs_atomic::write_report_file;
use crate::source::{load_snapshot, resolve_snapshot};

/// Arguments for `pactox check`.
#[derive(Debug, Args)]
pub(crate) struct CheckArgs {
    /// Head contract snapshot JSON file.
    #[arg(long)]
    pub(crate) input: Option<PathBuf>,
    /// Command string to capture the head contract live over `stdio`.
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
    /// Optional baseline contract snapshot JSON file for diff and delta checks.
    #[arg(long)]
    pub(crate) baseline: Option<PathBuf>,
    /// Optional path to a `.pactox.toml` configuration file.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Comma-separated compatibility profiles overriding `.pactox.toml`.
    #[arg(long, value_delimiter = ',')]
    pub(crate) providers: Option<Vec<Provider>>,
    /// Maximum allowed total catalog tokens overriding `.pactox.toml`.
    #[arg(long)]
    pub(crate) max_tokens: Option<usize>,
    /// Maximum allowed token delta against baseline overriding `.pactox.toml`.
    #[arg(long)]
    pub(crate) max_delta: Option<isize>,
    /// Minimum severity for security and annotation findings to fail CI.
    #[arg(long)]
    pub(crate) fail_on: Option<Severity>,
    /// Suppress compatibility and security findings already present in baseline.
    #[arg(long)]
    pub(crate) baseline_mode: bool,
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
    /// Enable opt-in BYOK semantic AI audit (`PX-AI-001`, `PX-AI-002`).
    #[arg(long)]
    pub(crate) ai_audit: bool,
    /// BYOK AI provider (`openai`, `anthropic`, `gemini`, `openai-compatible`).
    #[arg(long, default_value = "openai")]
    pub(crate) ai_provider: String,
    /// Optional model override for `--ai-audit`.
    #[arg(long)]
    pub(crate) ai_model: Option<String>,
    /// Optional base URL override for `--ai-audit` (for example Ollama).
    #[arg(long)]
    pub(crate) ai_base_url: Option<String>,
    /// Output format written to stdout.
    #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub(crate) format: OutputFormat,
}

struct CheckContext {
    providers: Vec<Provider>,
    sec_opts: SecurityOptions,
    diff_opts: DiffOptions,
    budget: TokenBudget,
    use_baseline_mode: bool,
    custom_rule_set: Option<CustomRuleSet>,
    timeout_secs: u64,
}

/// Runs the full all-in-one contract audit: diff, compat, token budget, security, and scorecard.
pub(crate) fn handle_check(args: CheckArgs) -> Result<i32> {
    let cfg = load_config(args.config.as_deref())?;
    let timeout_secs = args.timeout.unwrap_or(DEFAULT_TIMEOUT_SECS);
    let (head, timing) = resolve_snapshot(
        args.input.as_deref(),
        args.stdio.as_deref(),
        args.http.as_deref(),
        &args.headers,
        timeout_secs,
    )?;
    let base = match args.baseline.as_deref() {
        Some(path) => Some(load_snapshot(path)?),
        None => None,
    };
    let ctx = build_check_context(&args, &cfg, timeout_secs)?;

    let mut findings = collect_check_findings(&head, base.as_ref(), &ctx);
    if args.ai_audit {
        findings.extend(run_scoped_ai_audit(&args, &head, base.as_ref(), &ctx)?);
    }
    let tokens = evaluate_budget(&head, base.as_ref(), &ctx.budget);
    findings.extend(tokens.findings.clone());

    let scorecard = compute_scorecard(&findings);
    let artifact_uri = match args.input.as_deref() {
        Some(path) => normalize_sarif_uri(path),
        None => cfg.lockfile.clone(),
    };
    write_side_outputs(
        &args,
        &head.server.name,
        scorecard,
        &tokens,
        &findings,
        &artifact_uri,
    )?;

    let rendered = render_output(
        args.format,
        &head.server.name,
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
        compat_fail_on_warning: cfg.compat.fail_on_warning,
        security_fail_on: args.fail_on.unwrap_or(cfg.security.fail_on),
    };
    Ok(exit_codes::exit_code_for_findings(&findings, &policy))
}

fn build_check_context(
    args: &CheckArgs,
    cfg: &PactoxConfig,
    timeout_secs: u64,
) -> Result<CheckContext> {
    let custom_rules_path = args
        .rules
        .clone()
        .or_else(|| cfg.security.rules_file.as_deref().map(PathBuf::from));
    let custom_rule_set = match &custom_rules_path {
        Some(path) => Some(load_custom_rules(path)?),
        None => None,
    };
    Ok(CheckContext {
        providers: args
            .providers
            .clone()
            .unwrap_or_else(|| cfg.compat.providers.clone()),
        sec_opts: SecurityOptions {
            unicode_scan: cfg.security.unicode_scan,
            ansi_scan: cfg.security.ansi_scan,
            annotation_audit: cfg.security.annotation_audit,
            prompt_injection_scan: cfg.security.prompt_injection_scan,
        },
        diff_opts: DiffOptions {
            detect_description_drift: cfg.diff.detect_description_drift,
        },
        budget: TokenBudget {
            max_total: args.max_tokens.unwrap_or(cfg.tokens.max_total),
            max_delta: args.max_delta.unwrap_or(cfg.tokens.max_delta),
            warn_per_tool: cfg.tokens.warn_per_tool,
        },
        use_baseline_mode: args.baseline_mode || cfg.diff.baseline_mode,
        custom_rule_set,
        timeout_secs,
    })
}

fn collect_check_findings(
    head: &ContractSnapshot,
    base: Option<&ContractSnapshot>,
    ctx: &CheckContext,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if let Some(base_snap) = base {
        let diff = diff_snapshots_with_options(base_snap, head, &ctx.diff_opts);
        findings.extend(diff.findings);
    }

    let mut static_findings = collect_static_findings(head, ctx);
    if ctx.use_baseline_mode
        && let Some(base_snap) = base
    {
        let existing: BTreeSet<(String, String, String)> = collect_static_findings(base_snap, ctx)
            .into_iter()
            .map(|f| (f.rule_id.0, f.target, f.message))
            .collect();
        static_findings.retain(|f| {
            !existing.contains(&(f.rule_id.0.clone(), f.target.clone(), f.message.clone()))
        });
    }
    findings.extend(static_findings);
    findings
}

fn collect_static_findings(snapshot: &ContractSnapshot, ctx: &CheckContext) -> Vec<Finding> {
    let mut findings = check_compatibility(snapshot, &ctx.providers);
    findings.extend(scan_security_with_options(snapshot, &ctx.sec_opts));
    if let Some(rule_set) = &ctx.custom_rule_set {
        findings.extend(evaluate_custom_rules(snapshot, rule_set));
    }
    findings
}

fn run_scoped_ai_audit(
    args: &CheckArgs,
    head: &ContractSnapshot,
    base: Option<&ContractSnapshot>,
    ctx: &CheckContext,
) -> Result<Vec<Finding>> {
    let ai_cfg = resolve_ai_config(
        &args.ai_provider,
        args.ai_model.as_deref(),
        args.ai_base_url.as_deref(),
        ctx.timeout_secs,
    )?;
    if head.tools.is_empty() {
        return Ok(Vec::new());
    }
    if ctx.use_baseline_mode
        && let Some(base_snap) = base
    {
        let changed = changed_tool_names(head, base_snap);
        if changed.is_empty() {
            return Ok(Vec::new());
        }
        let ai_findings = run_ai_audit(head, &ai_cfg)?;
        return Ok(ai_findings
            .into_iter()
            .filter(|f| {
                f.target == "server:ai"
                    || f.target
                        .strip_prefix("tool:")
                        .is_some_and(|name| changed.contains(name))
                    || changed.iter().any(|name| f.message.contains(name.as_str()))
            })
            .collect());
    }
    Ok(run_ai_audit(head, &ai_cfg)?)
}

fn write_side_outputs(
    args: &CheckArgs,
    server_name: &str,
    scorecard: Scorecard,
    tokens: &TokenReport,
    findings: &[Finding],
    artifact_uri: &str,
) -> Result<()> {
    if let Some(sarif_path) = &args.sarif_out {
        let sarif_payload = render_sarif(findings, artifact_uri)?;
        write_report_file(sarif_path, &sarif_payload)?;
    }
    if let Some(md_path) = &args.markdown_out {
        let md_payload = render_markdown(server_name, scorecard, tokens, findings);
        write_report_file(md_path, &md_payload)?;
    }
    if let Some(html_path) = &args.html_out {
        let html_payload = render_html(server_name, scorecard, tokens, findings);
        write_report_file(html_path, &html_payload)?;
    }
    Ok(())
}

fn changed_tool_names(head: &ContractSnapshot, base: &ContractSnapshot) -> BTreeSet<String> {
    let base_by_name: BTreeMap<&str, &ToolContract> =
        base.tools.iter().map(|t| (t.name.as_str(), t)).collect();
    head.tools
        .iter()
        .filter(|tool| base_by_name.get(tool.name.as_str()) != Some(tool))
        .map(|tool| tool.name.clone())
        .collect()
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
