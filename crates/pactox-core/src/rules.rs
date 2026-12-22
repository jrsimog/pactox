//! Rule identifiers, severities, findings, and the built-in rule catalog.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// High-level rule family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RuleCategory {
    /// Contract breaking changes between snapshots.
    Breaking,
    /// Multi-LLM JSON Schema compatibility defects.
    Compatibility,
    /// Context token budget regressions.
    Tokens,
    /// Surface security, Unicode smuggling, and anti-rug-pull checks.
    Security,
    /// Hygiene and consistency of MCP `ToolAnnotations`.
    Annotations,
    /// Runtime protocol conformance and error-leakage checks.
    Conformance,
}

impl fmt::Display for RuleCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Breaking => "breaking",
            Self::Compatibility => "compatibility",
            Self::Tokens => "tokens",
            Self::Security => "security",
            Self::Annotations => "annotations",
            Self::Conformance => "conformance",
        };
        f.write_str(label)
    }
}

/// Severity level attached to a rule or finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Severity {
    /// Informational signal that does not reduce score heavily.
    Info,
    /// Minor defect or maintainability concern.
    Low,
    /// Real risk worth fixing before release.
    Medium,
    /// High-impact incompatibility or security exposure.
    High,
    /// Severe break or active spoofing/injection payload.
    Critical,
}

impl Severity {
    /// Maps severity to a SARIF 2.1.0 level string.
    #[must_use]
    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Info | Self::Low => "note",
            Self::Medium => "warning",
            Self::High | Self::Critical => "error",
        }
    }

    /// Point penalty applied by the deterministic scorecard.
    #[must_use]
    pub const fn penalty(self) -> u32 {
        match self {
            Self::Info => 0,
            Self::Low => 2,
            Self::Medium => 6,
            Self::High => 12,
            Self::Critical => 25,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        };
        f.write_str(label)
    }
}

impl FromStr for Severity {
    type Err = CoreError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "info" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err(CoreError::InvalidSeverity(value.to_string())),
        }
    }
}

/// Stable string identifier for a `pactox` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleId(pub String);

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Static specification entry for a documented rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RuleSpec {
    /// Unique stable code, such as `PX-CMP-001`.
    pub id: &'static str,
    /// Rule family.
    pub category: RuleCategory,
    /// Default severity.
    pub severity: Severity,
    /// Short human-readable title.
    pub title: &'static str,
    /// Technical explanation of why the condition matters in production.
    pub rationale: &'static str,
    /// Recommended fix guidance.
    pub remediation: &'static str,
}

/// A concrete issue emitted by an analysis pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Rule identifier matching an entry in [`RULE_CATALOG`].
    pub rule_id: RuleId,
    /// Rule category.
    pub category: RuleCategory,
    /// Finding severity.
    pub severity: Severity,
    /// Tool, resource, prompt, or server scope affected.
    pub target: String,
    /// Actionable message describing what triggered the rule.
    pub message: String,
}

impl Finding {
    /// Creates a new finding using metadata from [`RULE_CATALOG`].
    #[must_use]
    pub fn from_spec(
        spec: &RuleSpec,
        target: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            rule_id: RuleId(spec.id.to_string()),
            category: spec.category,
            severity: spec.severity,
            target: target.into(),
            message: message.into(),
        }
    }
}

/// Built-in catalog of verified, evidence-backed `pactox` rules.
pub const RULE_CATALOG: &[RuleSpec] = &[
    RuleSpec {
        id: "PX-BRK-001",
        category: RuleCategory::Breaking,
        severity: Severity::Critical,
        title: "Tool removed from server contract",
        rationale: "Existing agents and cached workflows fail immediately when a previously exposed tool disappears.",
        remediation: "Restore the tool, keep a deprecated alias during transition, or bump the major version.",
    },
    RuleSpec {
        id: "PX-BRK-002",
        category: RuleCategory::Breaking,
        severity: Severity::High,
        title: "New required input parameter added",
        rationale: "Clients sending calls built against the previous contract will fail schema validation.",
        remediation: "Make the new parameter optional with a safe default or bump the major version.",
    },
    RuleSpec {
        id: "PX-BRK-003",
        category: RuleCategory::Breaking,
        severity: Severity::High,
        title: "Incompatible inputSchema or outputSchema change",
        rationale: "Narrowing parameter types or removing output fields breaks callers expecting the prior contract.",
        remediation: "Preserve backward compatibility in existing fields or release a major version.",
    },
    RuleSpec {
        id: "PX-BRK-004",
        category: RuleCategory::Breaking,
        severity: Severity::High,
        title: "Resource, prompt, or behavioral annotation breaking change",
        rationale: "Removing resources or prompts, adding required prompt arguments, or relaxing safety annotations breaks clients relying on prior guarantees.",
        remediation: "Restore the prior contract surface and safety hints or bump the major version.",
    },
    RuleSpec {
        id: "PX-CMP-001",
        category: RuleCategory::Compatibility,
        severity: Severity::High,
        title: "Dangling required key in inputSchema",
        rationale: "Strict providers reject schemas whose required array references properties missing from properties.",
        remediation: "Declare every required key inside inputSchema.properties or remove it from required.",
    },
    RuleSpec {
        id: "PX-CMP-002",
        category: RuleCategory::Compatibility,
        severity: Severity::High,
        title: "Schema uses $ref unsupported by Gemini",
        rationale: "Google Gemini function declaration validators reject JSON Schema $ref references in tool parameters.",
        remediation: "Inline referenced sub-schemas before exposing tools/list to multi-provider clients.",
    },
    RuleSpec {
        id: "PX-CMP-003",
        category: RuleCategory::Compatibility,
        severity: Severity::High,
        title: "additionalProperties configuration incompatible with strict providers",
        rationale: "Gemini rejects additionalProperties at runtime, while OpenAI strict mode requires explicit additionalProperties: false on every object schema.",
        remediation: "Omit additionalProperties for cross-provider compatibility, or opt into the openai-strict profile with explicit additionalProperties: false.",
    },
    RuleSpec {
        id: "PX-CMP-004",
        category: RuleCategory::Compatibility,
        severity: Severity::High,
        title: "Tool name violates provider identifier constraints",
        rationale: "Major providers cap tool names at 64 characters and restrict characters to ASCII letters, digits, underscores, and hyphens.",
        remediation: "Shorten the tool name and restrict it to [a-zA-Z0-9_-].",
    },
    RuleSpec {
        id: "PX-CMP-005",
        category: RuleCategory::Compatibility,
        severity: Severity::High,
        title: "Duplicate tool, resource, or prompt identifier in snapshot",
        rationale: "Duplicate identifiers cause unpredictable shadowing across MCP clients and break deterministic contract diffing.",
        remediation: "Ensure every tool name, resource URI, and prompt name appears only once.",
    },
    RuleSpec {
        id: "PX-TOK-001",
        category: RuleCategory::Tokens,
        severity: Severity::Medium,
        title: "Catalog token budget exceeded",
        rationale: "Tool definitions are injected into every LLM turn, taxing latency and context windows before any prompt runs.",
        remediation: "Trim verbose descriptions, deduplicate schemas, or move niche tools behind profiles/toolsets.",
    },
    RuleSpec {
        id: "PX-TOK-002",
        category: RuleCategory::Tokens,
        severity: Severity::Medium,
        title: "PR token delta exceeded configured threshold",
        rationale: "Unnoticed per-PR growth compounds across turns and degrades tool selection accuracy.",
        remediation: "Tighten added tool schemas or raise max_delta intentionally in .pactox.toml.",
    },
    RuleSpec {
        id: "PX-TOK-003",
        category: RuleCategory::Tokens,
        severity: Severity::Low,
        title: "Single tool token footprint exceeded warn_per_tool threshold",
        rationale: "Overly large individual tool schemas disproportionately consume context and reduce tool-calling accuracy.",
        remediation: "Shorten tool descriptions and flatten deeply nested parameter docs or split into smaller tools.",
    },
    RuleSpec {
        id: "PX-SEC-001",
        category: RuleCategory::Security,
        severity: Severity::Critical,
        title: "Hidden or deceptive Unicode character detected",
        rationale: "Unicode tags, variation selectors, zero-width spaces, and BiDi controls conceal prompt-injection instructions from human reviewers.",
        remediation: "Strip invisible format/control characters from tool descriptions, schemas, and prompts.",
    },
    RuleSpec {
        id: "PX-SEC-002",
        category: RuleCategory::Security,
        severity: Severity::High,
        title: "Raw ANSI escape sequence in metadata",
        rationale: "ANSI control sequences can spoof terminal output and hide lines in CLI reviewers and CI logs.",
        remediation: "Remove raw escape bytes (0x1B) from tool and prompt metadata.",
    },
    RuleSpec {
        id: "PX-SEC-003",
        category: RuleCategory::Security,
        severity: Severity::Medium,
        title: "Description text changed between contract snapshots",
        rationale: "Modifying tool, resource, or prompt description text can introduce subtle behavior shifts or rug-pull prompt poisoning even when accompanied by schema edits.",
        remediation: "Review description edits carefully in PR diff and verify no hidden imperatives were introduced.",
    },
    RuleSpec {
        id: "PX-ANN-001",
        category: RuleCategory::Annotations,
        severity: Severity::High,
        title: "Contradictory readOnlyHint on mutating tool name",
        rationale: "Marking a delete, remove, write, send, or exec tool as readOnlyHint: true misleads clients and safety gates.",
        remediation: "Set readOnlyHint: false and destructiveHint appropriately for mutating operations.",
    },
    RuleSpec {
        id: "PX-ANN-002",
        category: RuleCategory::Annotations,
        severity: Severity::Low,
        title: "Missing ToolAnnotations on potentially mutating tool",
        rationale: "Explicit annotations allow clients and safe smoke tests to separate read-only queries from side-effecting calls.",
        remediation: "Declare readOnlyHint and destructiveHint on every tool with side effects.",
    },
    RuleSpec {
        id: "PX-SEC-004",
        category: RuleCategory::Security,
        severity: Severity::High,
        title: "Textual prompt injection or tool poisoning directive detected",
        rationale: "Embedded imperative tags, instruction overrides, concealment phrases, sensitive credential file targets, or covert exfiltration directives can hijack model behavior.",
        remediation: "Remove hidden instructions, override phrases, and unrelated credential file references from tool, resource, prompt, and schema text.",
    },
    RuleSpec {
        id: "PX-SEC-005",
        category: RuleCategory::Security,
        severity: Severity::High,
        title: "Cross-server tool name collision or shadowing detected",
        rationale: "When multiple configured MCP servers expose the same tool name, clients may route calls to an unintended server or allow a lower-trust tool to shadow a trusted one.",
        remediation: "Namespace or rename colliding tools so each tool name is unique across all servers in your MCP client configuration.",
    },
    RuleSpec {
        id: "PX-CONF-001",
        category: RuleCategory::Conformance,
        severity: Severity::High,
        title: "Server accepted unknown tool call without returning an error",
        rationale: "MCP servers must reject calls to unregistered tool names with a JSON-RPC error or MCP isError result so clients do not treat silent fallbacks as valid execution.",
        remediation: "Return JSON-RPC -32601/-32602 or an isError: true tool result when tools/call receives an unknown tool name.",
    },
    RuleSpec {
        id: "PX-CONF-002",
        category: RuleCategory::Conformance,
        severity: Severity::Medium,
        title: "Server accepted invalid tool arguments without validation error",
        rationale: "Accepting type-mismatched values for required parameters can hide data corruption, bypass safety checks, or cause unpredictable runtime failures.",
        remediation: "Validate tools/call arguments against inputSchema and reject invalid types with JSON-RPC -32602 or isError: true.",
    },
    RuleSpec {
        id: "PX-CONF-003",
        category: RuleCategory::Conformance,
        severity: Severity::Medium,
        title: "Server error response leaked stack trace or host filesystem path",
        rationale: "Exposing internal stack traces, backtraces, or local filesystem paths inside error responses assists reconnaissance and leaks environment details to LLM context windows.",
        remediation: "Return concise, sanitized error messages to MCP callers and write full diagnostics only to server-side logs.",
    },
    RuleSpec {
        id: "PX-CONF-004",
        category: RuleCategory::Conformance,
        severity: Severity::Medium,
        title: "Server failed or rejected MCP ping liveness probe",
        rationale: "The MCP specification expects servers to respond to `ping` requests with an empty object so clients and supervisors can verify session liveness.",
        remediation: "Handle JSON-RPC `ping` requests by returning `{}` without errors or hangs.",
    },
    RuleSpec {
        id: "PX-CONF-005",
        category: RuleCategory::Conformance,
        severity: Severity::Medium,
        title: "Initialize handshake omitted required identity or tool capabilities",
        rationale: "Clients rely on `protocolVersion`, `serverInfo.name`, and declared `capabilities.tools` during `initialize` to negotiate features accurately.",
        remediation: "Return non-empty `protocolVersion` and `serverInfo.name`, and declare `capabilities.tools` whenever exposing tools.",
    },
    RuleSpec {
        id: "PX-CONF-006",
        category: RuleCategory::Conformance,
        severity: Severity::High,
        title: "Live tool response violated declared outputSchema",
        rationale: "When a tool advertises an `outputSchema`, callers expect `structuredContent` conforming to the declared JSON Schema types and required fields.",
        remediation: "Return `structuredContent` matching `outputSchema` or update the schema to match actual runtime output.",
    },
    RuleSpec {
        id: "PX-AI-001",
        category: RuleCategory::Security,
        severity: Severity::High,
        title: "BYOK semantic analyzer flagged potential paraphrased prompt injection",
        rationale: "Reworded or indirect instructions embedded in tool metadata can manipulate model actions even without explicit tags or invisible characters.",
        remediation: "Rewrite flagged descriptions to document factual tool behavior only, without behavioral directives to the assistant.",
    },
    RuleSpec {
        id: "PX-AI-002",
        category: RuleCategory::Security,
        severity: Severity::Medium,
        title: "BYOK semantic analyzer flagged ambiguous overlap between tools",
        rationale: "Tools with heavily overlapping descriptions degrade LLM routing reliability and can cause unintended tool execution.",
        remediation: "Clarify boundaries between overlapping tools or merge redundant operations.",
    },
];

/// Looks up a rule specification by exact ID.
#[must_use]
pub fn find_rule(id: &str) -> Option<&'static RuleSpec> {
    RULE_CATALOG.iter().find(|spec| spec.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_contains_expected_rule_families() {
        assert!(find_rule("PX-BRK-001").is_some());
        assert!(find_rule("PX-CMP-001").is_some());
        assert!(find_rule("PX-TOK-001").is_some());
        assert!(find_rule("PX-SEC-001").is_some());
        assert!(find_rule("PX-SEC-004").is_some());
        assert!(find_rule("PX-SEC-005").is_some());
        assert!(find_rule("PX-ANN-001").is_some());
        assert!(find_rule("PX-CONF-001").is_some());
        assert!(find_rule("PX-CONF-002").is_some());
        assert!(find_rule("PX-CONF-003").is_some());
        assert!(find_rule("PX-CONF-004").is_some());
        assert!(find_rule("PX-CONF-005").is_some());
        assert!(find_rule("PX-CONF-006").is_some());
        assert!(find_rule("PX-AI-001").is_some());
        assert!(find_rule("PX-AI-002").is_some());
        assert_eq!(RULE_CATALOG.len(), 27);
        assert!(find_rule("PX-DOES-NOT-EXIST").is_none());
    }
}
