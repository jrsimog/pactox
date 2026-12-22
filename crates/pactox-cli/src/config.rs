//! Configuration loading and validation for `.pactox.toml`.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use pactox_core::{CustomRuleSet, Provider, Severity};
use serde::Deserialize;

pub(crate) const STARTER_CONFIG: &str = r#"lockfile = "mcp.lock.json"
spec_version = "2026-07-28"

[compat]
providers = ["claude", "gemini", "openai", "cursor", "vscode"]
fail_on_warning = false

[tokens]
max_total = 4000
max_delta = 300
warn_per_tool = 350

[security]
unicode_scan = true
ansi_scan = true
annotation_audit = true
prompt_injection_scan = true
fail_on = "high"

[diff]
fail_on_breaking = true
detect_description_drift = true
baseline_mode = false

[smoke]
timeout_seconds = 10
read_only_only = true
check_conformance = false
"#;

/// Top-level `.pactox.toml` configuration model.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PactoxConfig {
    /// Default lockfile path used by `snapshot` and `diff`.
    pub lockfile: String,
    /// Target MCP specification revision.
    pub spec_version: String,
    /// Multi-provider compatibility settings.
    pub compat: CompatConfig,
    /// Token budget settings.
    pub tokens: TokensConfig,
    /// Surface security scan settings.
    pub security: SecurityConfig,
    /// Contract diff settings.
    pub diff: DiffConfig,
    /// Safe smoke selection settings.
    pub smoke: SmokeConfig,
}

impl Default for PactoxConfig {
    fn default() -> Self {
        Self {
            lockfile: "mcp.lock.json".to_string(),
            spec_version: "2026-07-28".to_string(),
            compat: CompatConfig::default(),
            tokens: TokensConfig::default(),
            security: SecurityConfig::default(),
            diff: DiffConfig::default(),
            smoke: SmokeConfig::default(),
        }
    }
}

/// `[compat]` section of `.pactox.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CompatConfig {
    /// Provider profiles evaluated by `compat` and `check`.
    pub providers: Vec<Provider>,
    /// Fail CI when medium/low compatibility warnings occur.
    pub fail_on_warning: bool,
}

impl Default for CompatConfig {
    fn default() -> Self {
        Self {
            providers: Provider::default_profiles().to_vec(),
            fail_on_warning: false,
        }
    }
}

/// `[tokens]` section of `.pactox.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TokensConfig {
    /// Maximum allowed total tokens across all exposed tools.
    pub max_total: usize,
    /// Maximum allowed token delta relative to baseline.
    pub max_delta: isize,
    /// Optional per-tool token warning threshold.
    pub warn_per_tool: Option<usize>,
}

impl Default for TokensConfig {
    fn default() -> Self {
        Self {
            max_total: 4_000,
            max_delta: 300,
            warn_per_tool: Some(350),
        }
    }
}

/// `[security]` section of `.pactox.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    /// Enable invisible Unicode character scanning.
    pub unicode_scan: bool,
    /// Enable raw ANSI escape sequence scanning.
    pub ansi_scan: bool,
    /// Enable `ToolAnnotations` consistency audit.
    pub annotation_audit: bool,
    /// Enable textual prompt injection and tool poisoning scanning.
    pub prompt_injection_scan: bool,
    /// Optional path to a custom declarative rules TOML file (`[[rules]]`).
    pub rules_file: Option<String>,
    /// Minimum severity that causes CI failure for security and annotation findings.
    pub fail_on: Severity,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            unicode_scan: true,
            ansi_scan: true,
            annotation_audit: true,
            prompt_injection_scan: true,
            rules_file: None,
            fail_on: Severity::High,
        }
    }
}

/// `[diff]` section of `.pactox.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DiffConfig {
    /// Return breaking-change exit code when breaking findings are emitted.
    pub fail_on_breaking: bool,
    /// Emit `PX-SEC-003` when descriptions change between snapshots.
    pub detect_description_drift: bool,
    /// Suppress compatibility and security findings that already exist in baseline.
    pub baseline_mode: bool,
}

impl Default for DiffConfig {
    fn default() -> Self {
        Self {
            fail_on_breaking: true,
            detect_description_drift: true,
            baseline_mode: false,
        }
    }
}

/// `[smoke]` section of `.pactox.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SmokeConfig {
    /// Reserved execution timeout for live smoke tests.
    pub timeout_seconds: u64,
    /// Restrict smoke selection to tools explicitly marked `readOnlyHint: true`.
    pub read_only_only: bool,
    /// Run safe runtime conformance probes (`PX-CONF-001..003`) during `smoke --execute`.
    pub check_conformance: bool,
}

impl Default for SmokeConfig {
    fn default() -> Self {
        Self {
            timeout_seconds: 10,
            read_only_only: true,
            check_conformance: false,
        }
    }
}

/// Loads `.pactox.toml` from an explicit path or falls back to defaults when absent.
pub fn load_config(explicit: Option<&Path>) -> Result<PactoxConfig> {
    let path = match explicit {
        Some(p) => {
            if !p.exists() {
                bail!("configuration file not found: {}", p.display());
            }
            p
        }
        None => {
            let default_path = Path::new(".pactox.toml");
            if !default_path.exists() {
                return Ok(PactoxConfig::default());
            }
            default_path
        }
    };

    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let parsed: PactoxConfig = toml::from_str(trimmed)
        .with_context(|| format!("invalid TOML configuration in {}", path.display()))?;
    Ok(parsed)
}

/// Loads user-defined declarative custom rules from a TOML file (`[[rules]]`).
pub fn load_custom_rules(path: &Path) -> Result<CustomRuleSet> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let parsed: CustomRuleSet = toml::from_str(trimmed)
        .with_context(|| format!("invalid custom rules TOML in {}", path.display()))?;
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_example_config_template() {
        let cfg: PactoxConfig = toml::from_str(STARTER_CONFIG).unwrap();
        assert_eq!(cfg.lockfile, "mcp.lock.json");
        assert_eq!(cfg.tokens.max_total, 4000);
        assert_eq!(cfg.tokens.max_delta, 300);
        assert_eq!(cfg.tokens.warn_per_tool, Some(350));
        assert_eq!(cfg.security.fail_on, Severity::High);
        assert!(cfg.security.prompt_injection_scan);
        assert!(cfg.smoke.read_only_only);
        assert!(!cfg.smoke.check_conformance);
        assert!(!cfg.compat.providers.contains(&Provider::OpenAiStrict));
    }

    #[test]
    fn starter_config_matches_workspace_example_when_present() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.pactox.example.toml");
        if path.exists() {
            let on_disk = fs::read_to_string(path).unwrap();
            assert_eq!(on_disk.replace("\r\n", "\n"), STARTER_CONFIG);
        }
    }

    #[test]
    fn rejects_unknown_config_field() {
        let invalid = "unknown_key = true\n";
        assert!(toml::from_str::<PactoxConfig>(invalid).is_err());
    }
}
