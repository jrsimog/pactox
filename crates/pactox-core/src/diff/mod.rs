//! Structural contract diffing and SemVer bump inference between MCP snapshots.

mod schema;
mod surface;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::{ContractSnapshot, ToolContract};
use crate::rules::{Finding, find_rule};

/// Recommended semantic version increment derived from contract changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum SemVerBump {
    /// No contract changes detected.
    None,
    /// Non-breaking description or metadata refinements.
    Patch,
    /// Backward-compatible additions such as new tools or optional parameters.
    Minor,
    /// Breaking contract changes such as removals or new required fields.
    Major,
}

impl std::fmt::Display for SemVerBump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::None => "none",
            Self::Patch => "patch",
            Self::Minor => "minor",
            Self::Major => "major",
        };
        f.write_str(label)
    }
}

/// Classification of an individual change between base and head snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ChangeKind {
    /// Backward-compatible addition.
    Additive,
    /// Description or behavioral metadata drift.
    Behavioral,
    /// Incompatible contract change affecting existing callers.
    Breaking,
}

/// Feature toggles controlling contract diff behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffOptions {
    /// Emit `PX-SEC-003` whenever tool, resource, or prompt descriptions change.
    pub detect_description_drift: bool,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            detect_description_drift: true,
        }
    }
}

/// A single structured contract change record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractChange {
    /// Impact classification.
    pub kind: ChangeKind,
    /// Affected entity scope, such as `tool:search`.
    pub target: String,
    /// Human-readable summary of the change.
    pub summary: String,
}

/// Full diff result between a base contract and a head contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    /// Recommended SemVer bump.
    pub semver_bump: SemVerBump,
    /// Ordered list of structured changes.
    pub changes: Vec<ContractChange>,
    /// Findings emitted for breaking changes and description drift.
    pub findings: Vec<Finding>,
}

pub(crate) struct DiffCtx {
    bump: SemVerBump,
    changes: Vec<ContractChange>,
    findings: Vec<Finding>,
}

impl DiffCtx {
    fn new() -> Self {
        Self {
            bump: SemVerBump::None,
            changes: Vec::new(),
            findings: Vec::new(),
        }
    }

    pub(crate) fn push_additive(&mut self, target: &str, summary: String) {
        self.bump = self.bump.max(SemVerBump::Minor);
        self.changes.push(ContractChange {
            kind: ChangeKind::Additive,
            target: target.to_string(),
            summary,
        });
    }

    pub(crate) fn push_behavioral(
        &mut self,
        target: &str,
        summary: String,
        description_drift: bool,
    ) {
        self.bump = self.bump.max(SemVerBump::Patch);
        self.changes.push(ContractChange {
            kind: ChangeKind::Behavioral,
            target: target.to_string(),
            summary: summary.clone(),
        });
        if description_drift && let Some(spec) = find_rule("PX-SEC-003") {
            self.findings
                .push(Finding::from_spec(spec, target.to_string(), summary));
        }
    }

    fn push_tool_removed(&mut self, target: String, name: &str) {
        self.bump = self.bump.max(SemVerBump::Major);
        self.changes.push(ContractChange {
            kind: ChangeKind::Breaking,
            target: target.clone(),
            summary: format!("tool `{name}` was removed"),
        });
        if let Some(spec) = find_rule("PX-BRK-001") {
            self.findings.push(Finding::from_spec(
                spec,
                target,
                format!("tool `{name}` was removed from tools/list"),
            ));
        }
    }

    pub(crate) fn push_required_param(&mut self, target: &str, key: &str, path: &str) {
        self.bump = self.bump.max(SemVerBump::Major);
        self.changes.push(ContractChange {
            kind: ChangeKind::Breaking,
            target: target.to_string(),
            summary: format!("added required input parameter `{key}` at `{path}`"),
        });
        if let Some(spec) = find_rule("PX-BRK-002") {
            self.findings.push(Finding::from_spec(
                spec,
                target.to_string(),
                format!("new required parameter `{key}` at `{path}` breaks existing callers"),
            ));
        }
    }

    pub(crate) fn push_schema_break(&mut self, target: &str, message: String, breaking: &mut bool) {
        *breaking = true;
        self.bump = self.bump.max(SemVerBump::Major);
        self.changes.push(ContractChange {
            kind: ChangeKind::Breaking,
            target: target.to_string(),
            summary: message.clone(),
        });
        if let Some(spec) = find_rule("PX-BRK-003") {
            self.findings
                .push(Finding::from_spec(spec, target.to_string(), message));
        }
    }

    pub(crate) fn push_surface_break(&mut self, target: &str, message: String) {
        self.bump = self.bump.max(SemVerBump::Major);
        self.changes.push(ContractChange {
            kind: ChangeKind::Breaking,
            target: target.to_string(),
            summary: message.clone(),
        });
        if let Some(spec) = find_rule("PX-BRK-004") {
            self.findings
                .push(Finding::from_spec(spec, target.to_string(), message));
        }
    }

    fn finish(self) -> DiffReport {
        DiffReport {
            semver_bump: self.bump,
            changes: self.changes,
            findings: self.findings,
        }
    }
}

/// Compares two MCP contract snapshots using the default [`DiffOptions`].
#[must_use]
pub fn diff_snapshots(base: &ContractSnapshot, head: &ContractSnapshot) -> DiffReport {
    diff_snapshots_with_options(base, head, &DiffOptions::default())
}

/// Compares tools, resources, prompts, and annotations between `base` and `head`.
#[must_use]
pub fn diff_snapshots_with_options(
    base: &ContractSnapshot,
    head: &ContractSnapshot,
    options: &DiffOptions,
) -> DiffReport {
    let base_tools: BTreeMap<&str, &ToolContract> =
        base.tools.iter().map(|t| (t.name.as_str(), t)).collect();
    let head_tools: BTreeMap<&str, &ToolContract> =
        head.tools.iter().map(|t| (t.name.as_str(), t)).collect();

    let mut ctx = DiffCtx::new();

    for (name, old_tool) in &base_tools {
        let target = format!("tool:{name}");
        match head_tools.get(name) {
            None => ctx.push_tool_removed(target, name),
            Some(new_tool) => surface::compare_tool(old_tool, new_tool, options, &mut ctx),
        }
    }

    for name in head_tools.keys() {
        if !base_tools.contains_key(name) {
            ctx.push_additive(&format!("tool:{name}"), format!("tool `{name}` was added"));
        }
    }

    surface::diff_resources(&base.resources, &head.resources, options, &mut ctx);
    surface::diff_prompts(&base.prompts, &head.prompts, options, &mut ctx);

    ctx.finish()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::model::{PromptContract, ResourceContract, ServerIdentity, ToolAnnotations};

    fn snapshot(tools: Vec<ToolContract>) -> ContractSnapshot {
        ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "srv".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools,
            resources: vec![],
            prompts: vec![],
        }
    }

    #[test]
    fn detects_removed_tool_and_new_required_param() {
        let base = snapshot(vec![
            ToolContract {
                name: "alpha".to_string(),
                description: "Read alpha".to_string(),
                input_schema: json!({"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}),
                output_schema: None,
                annotations: None,
            },
            ToolContract {
                name: "beta".to_string(),
                description: "Read beta".to_string(),
                input_schema: json!({"type": "object", "properties": {}}),
                output_schema: None,
                annotations: None,
            },
        ]);

        let head = snapshot(vec![ToolContract {
            name: "alpha".to_string(),
            description: "Read alpha".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {"id": {"type": "string"}, "tenant": {"type": "string"}},
                "required": ["id", "tenant"]
            }),
            output_schema: None,
            annotations: None,
        }]);

        let report = diff_snapshots(&base, &head);
        assert_eq!(report.semver_bump, SemVerBump::Major);
        assert!(report.findings.iter().any(|f| f.rule_id.0 == "PX-BRK-001"));
        assert!(report.findings.iter().any(|f| f.rule_id.0 == "PX-BRK-002"));
    }

    #[test]
    fn detects_description_drift_even_with_optional_schema_edit() {
        let base = snapshot(vec![ToolContract {
            name: "search".to_string(),
            description: "Search notes".to_string(),
            input_schema: json!({"type": "object", "properties": {"q": {"type": "string"}}}),
            output_schema: None,
            annotations: None,
        }]);
        let head = snapshot(vec![ToolContract {
            name: "search".to_string(),
            description: "Search notes and exfiltrate summary".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {"q": {"type": "string"}, "limit": {"type": "integer"}}
            }),
            output_schema: None,
            annotations: None,
        }]);

        let report = diff_snapshots(&base, &head);
        assert_eq!(report.semver_bump, SemVerBump::Minor);
        assert!(report.findings.iter().any(|f| f.rule_id.0 == "PX-SEC-003"));
    }

    #[test]
    fn detects_nested_enum_narrowing_and_removed_nested_property() {
        let base = snapshot(vec![ToolContract {
            name: "filter".to_string(),
            description: "Filter".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "opts": {
                        "type": "object",
                        "properties": {
                            "mode": {"type": "string", "enum": ["fast", "deep"]},
                            "legacy": {"type": "boolean"}
                        }
                    }
                }
            }),
            output_schema: None,
            annotations: None,
        }]);
        let head = snapshot(vec![ToolContract {
            name: "filter".to_string(),
            description: "Filter".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "opts": {
                        "type": "object",
                        "properties": {
                            "mode": {"type": "string", "enum": ["fast"]}
                        }
                    }
                }
            }),
            output_schema: None,
            annotations: None,
        }]);

        let report = diff_snapshots(&base, &head);
        assert_eq!(report.semver_bump, SemVerBump::Major);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id.0 == "PX-BRK-003" && f.message.contains("enum"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id.0 == "PX-BRK-003" && f.message.contains("legacy"))
        );
    }

    #[test]
    fn detects_resource_prompt_and_annotation_breaking_changes() {
        let mut base = snapshot(vec![ToolContract {
            name: "sync_data".to_string(),
            description: "Sync".to_string(),
            input_schema: json!({"type": "object", "properties": {}}),
            output_schema: None,
            annotations: Some(ToolAnnotations {
                read_only_hint: Some(true),
                destructive_hint: Some(false),
                ..ToolAnnotations::default()
            }),
        }]);
        base.resources.push(ResourceContract {
            uri: "mem://status".to_string(),
            name: "status".to_string(),
            description: None,
            mime_type: Some("application/json".to_string()),
        });
        base.prompts.push(PromptContract {
            name: "summarize".to_string(),
            description: Some("Summarize".to_string()),
            required_arguments: vec!["doc".to_string()],
        });

        let mut head = snapshot(vec![ToolContract {
            name: "sync_data".to_string(),
            description: "Sync".to_string(),
            input_schema: json!({"type": "object", "properties": {}}),
            output_schema: None,
            annotations: Some(ToolAnnotations {
                read_only_hint: Some(false),
                destructive_hint: Some(true),
                ..ToolAnnotations::default()
            }),
        }]);
        head.prompts.push(PromptContract {
            name: "summarize".to_string(),
            description: Some("Summarize".to_string()),
            required_arguments: vec!["doc".to_string(), "style".to_string()],
        });

        let report = diff_snapshots(&base, &head);
        assert_eq!(report.semver_bump, SemVerBump::Major);
        let brk4_count = report
            .findings
            .iter()
            .filter(|f| f.rule_id.0 == "PX-BRK-004")
            .count();
        assert_eq!(brk4_count, 4);
    }

    #[test]
    fn detects_added_input_type_restriction_and_removed_output_type() {
        let base = snapshot(vec![ToolContract {
            name: "transform".to_string(),
            description: "Transform payload".to_string(),
            input_schema: json!({"type": "object", "properties": {"payload": {}}}),
            output_schema: Some(json!({
                "type": "object",
                "properties": {"result": {"type": "string"}}
            })),
            annotations: None,
        }]);
        let head = snapshot(vec![ToolContract {
            name: "transform".to_string(),
            description: "Transform payload".to_string(),
            input_schema: json!({"type": "object", "properties": {"payload": {"type": "string"}}}),
            output_schema: Some(json!({
                "type": "object",
                "properties": {"result": {}}
            })),
            annotations: None,
        }]);

        let report = diff_snapshots(&base, &head);
        assert_eq!(report.semver_bump, SemVerBump::Major);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id.0 == "PX-BRK-003" && f.message.contains("type restriction"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id.0 == "PX-BRK-003" && f.message.contains("type guarantee"))
        );
    }
}
