//! Granular process exit codes for deterministic CI gates.

use pactox_core::{Finding, RuleCategory, Severity};

/// Audit passed with zero blocking findings.
pub const EXIT_OK: i32 = 0;

/// Runtime, I/O, parsing, or configuration error.
pub const EXIT_RUNTIME: i32 = 2;

/// Breaking contract changes detected between snapshots.
pub const EXIT_BREAKING: i32 = 10;

/// Multi-provider JSON Schema compatibility error detected.
pub const EXIT_COMPAT: i32 = 11;

/// Token budget ceiling or PR delta limit exceeded.
pub const EXIT_BUDGET: i32 = 12;

/// Surface security, Unicode smuggling, or annotation contradiction detected.
pub const EXIT_SECURITY: i32 = 13;

/// Runtime conformance or error-leakage finding detected.
pub const EXIT_CONFORMANCE: i32 = 14;

/// Severity and toggle policy controlling when findings fail CI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitPolicy {
    /// Fail CI when breaking findings are present.
    pub fail_on_breaking: bool,
    /// Fail CI for compatibility warnings below `High`.
    pub compat_fail_on_warning: bool,
    /// Minimum severity that triggers `EXIT_SECURITY` for security and annotation findings.
    pub security_fail_on: Severity,
}

impl Default for ExitPolicy {
    fn default() -> Self {
        Self {
            fail_on_breaking: true,
            compat_fail_on_warning: false,
            security_fail_on: Severity::High,
        }
    }
}

/// Computes the highest-priority CI exit code from a slice of findings and `policy`.
#[must_use]
pub fn exit_code_for_findings(findings: &[Finding], policy: &ExitPolicy) -> i32 {
    if findings.iter().any(|f| {
        matches!(
            f.category,
            RuleCategory::Security | RuleCategory::Annotations
        ) && f.severity >= policy.security_fail_on
    }) {
        return EXIT_SECURITY;
    }
    if policy.fail_on_breaking
        && findings
            .iter()
            .any(|f| f.category == RuleCategory::Breaking)
    {
        return EXIT_BREAKING;
    }
    if findings.iter().any(|f| {
        f.category == RuleCategory::Compatibility
            && (f.severity >= Severity::High || policy.compat_fail_on_warning)
    }) {
        return EXIT_COMPAT;
    }
    if findings
        .iter()
        .any(|f| f.category == RuleCategory::Conformance)
    {
        return EXIT_CONFORMANCE;
    }
    if findings
        .iter()
        .any(|f| f.category == RuleCategory::Tokens && f.severity >= Severity::Medium)
    {
        return EXIT_BUDGET;
    }
    EXIT_OK
}
