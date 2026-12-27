//! Pure, deterministic analysis core for `pactox`.
//!
//! This crate performs zero filesystem I/O, zero network requests, and requires no
//! async runtime. It powers contract snapshots, structural diffing with SemVer
//! inference, multi-LLM JSON Schema compatibility checks, token budget evaluation,
//! surface security, textual tool-poisoning (`PX-SEC-004`), custom declarative
//! rules (`PX-CUST-*`), deterministic autofix, multi-server tool-shadowing audits
//! (`PX-SEC-005`), runtime conformance evaluation (`PX-CONF-001..006`), scoring,
//! and SARIF/Markdown/HTML/terminal rendering.

pub mod autofix;
pub mod compat;
pub mod conformance;
pub mod custom_rules;
pub mod diff;
pub mod error;
pub mod html;
pub mod model;
pub mod multi;
pub mod report;
pub mod rules;
pub mod score;
pub mod security;
mod text_hygiene;
pub mod tokens;

pub use autofix::{AppliedFix, FixReport, autofix_snapshot};
pub use compat::{Provider, check_compatibility};
pub use conformance::{
    ConformanceObservation, InitConformanceMeta, OutputSchemaCheck, ProbeOutcome,
    detect_error_leak, evaluate_conformance,
};
pub use custom_rules::{CustomRule, CustomRuleSet, RuleSurface, evaluate_custom_rules};
pub use diff::{
    ChangeKind, ContractChange, DiffOptions, DiffReport, SemVerBump, diff_snapshots,
    diff_snapshots_with_options,
};
pub use error::CoreError;
pub use html::{render_html, render_multi_html};
pub use model::{
    ContractSnapshot, PromptContract, ResourceContract, ServerIdentity, ToolAnnotations,
    ToolContract,
};
pub use multi::{
    MultiServerReport, NamedSnapshot, ServerAuditSummary, audit_multi_server, render_multi_json,
    render_multi_markdown, render_multi_terminal, scan_cross_server_collisions,
};
pub use report::{render_diff_json, render_json, render_markdown, render_sarif, render_terminal};
pub use rules::{Finding, RULE_CATALOG, RuleCategory, RuleId, RuleSpec, Severity, find_rule};
pub use score::{Grade, Scorecard, compute_scorecard};
pub use security::{
    SecurityOptions, detect_prompt_injection, scan_security, scan_security_with_options,
};
pub use tokens::{TokenBudget, TokenReport, ToolTokenCount, estimate_tokens, evaluate_budget};
