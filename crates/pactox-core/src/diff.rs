//! Structural contract diffing and SemVer bump inference between MCP snapshots.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::{
    ContractSnapshot, PromptContract, ResourceContract, ToolAnnotations, ToolContract,
};
use crate::rules::{Finding, find_rule};

const MAX_SCHEMA_DEPTH: usize = 64;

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

struct DiffCtx {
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

    fn push_additive(&mut self, target: &str, summary: String) {
        self.bump = self.bump.max(SemVerBump::Minor);
        self.changes.push(ContractChange {
            kind: ChangeKind::Additive,
            target: target.to_string(),
            summary,
        });
    }

    fn push_behavioral(&mut self, target: &str, summary: String, description_drift: bool) {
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

    fn push_required_param(&mut self, target: &str, key: &str, path: &str) {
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

    fn push_schema_break(&mut self, target: &str, message: String, breaking: &mut bool) {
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

    fn push_surface_break(&mut self, target: &str, message: String) {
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
            None => {
                ctx.bump = ctx.bump.max(SemVerBump::Major);
                ctx.changes.push(ContractChange {
                    kind: ChangeKind::Breaking,
                    target: target.clone(),
                    summary: format!("tool `{name}` was removed"),
                });
                if let Some(spec) = find_rule("PX-BRK-001") {
                    ctx.findings.push(Finding::from_spec(
                        spec,
                        target,
                        format!("tool `{name}` was removed from tools/list"),
                    ));
                }
            }
            Some(new_tool) => {
                compare_tool(old_tool, new_tool, options, &mut ctx);
            }
        }
    }

    for name in head_tools.keys() {
        if !base_tools.contains_key(name) {
            ctx.push_additive(&format!("tool:{name}"), format!("tool `{name}` was added"));
        }
    }

    diff_resources(&base.resources, &head.resources, options, &mut ctx);
    diff_prompts(&base.prompts, &head.prompts, options, &mut ctx);

    ctx.finish()
}

fn compare_tool(
    old_tool: &ToolContract,
    new_tool: &ToolContract,
    options: &DiffOptions,
    ctx: &mut DiffCtx,
) {
    let target = format!("tool:{}", new_tool.name);

    if old_tool.input_schema != new_tool.input_schema {
        let mut breaking = false;
        diff_input_schema(
            &old_tool.input_schema,
            &new_tool.input_schema,
            "inputSchema",
            &target,
            0,
            &mut breaking,
            ctx,
        );
        if !breaking {
            ctx.push_additive(
                &target,
                "inputSchema updated without breaking existing callers".to_string(),
            );
        }
    }

    compare_output_schema(
        old_tool.output_schema.as_ref(),
        new_tool.output_schema.as_ref(),
        &target,
        ctx,
    );

    compare_annotations(
        old_tool.annotations.as_ref(),
        new_tool.annotations.as_ref(),
        &target,
        ctx,
    );

    if old_tool.description != new_tool.description {
        ctx.push_behavioral(
            &target,
            "tool description text changed between snapshots".to_string(),
            options.detect_description_drift,
        );
    }
}

fn diff_input_schema(
    old: &Value,
    new: &Value,
    path: &str,
    target: &str,
    depth: usize,
    breaking: &mut bool,
    ctx: &mut DiffCtx,
) {
    if depth > MAX_SCHEMA_DEPTH || old == new {
        return;
    }

    let old_required = required_keys(old);
    let new_required = required_keys(new);
    for key in new_required.difference(&old_required) {
        *breaking = true;
        ctx.push_required_param(target, key, path);
    }

    match (old.get("type"), new.get("type")) {
        (None, Some(_)) => {
            ctx.push_schema_break(
                target,
                format!("added JSON Schema type restriction at `{path}`"),
                breaking,
            );
        }
        (Some(old_ty), Some(new_ty)) if !is_type_widening(old_ty, new_ty) => {
            ctx.push_schema_break(
                target,
                format!("incompatible JSON Schema type change at `{path}`"),
                breaking,
            );
        }
        _ => {}
    }

    check_input_enum_narrowing(old, new, path, target, breaking, ctx);
    check_input_constraints(old, new, path, target, breaking, ctx);

    let old_props = property_map(old);
    let new_props = property_map(new);
    for (prop, old_def) in old_props {
        let child_path = format!("{path}.properties.{prop}");
        match new_props.get(prop) {
            None => {
                ctx.push_schema_break(
                    target,
                    format!("removed input property `{prop}` at `{child_path}`"),
                    breaking,
                );
            }
            Some(new_def) => {
                diff_input_schema(
                    old_def,
                    new_def,
                    &child_path,
                    target,
                    depth + 1,
                    breaking,
                    ctx,
                );
            }
        }
    }

    if let (Some(old_items), Some(new_items)) = (old.get("items"), new.get("items"))
        && old_items.is_object()
        && new_items.is_object()
    {
        diff_input_schema(
            old_items,
            new_items,
            &format!("{path}.items"),
            target,
            depth + 1,
            breaking,
            ctx,
        );
    }
}

fn compare_output_schema(
    old: Option<&Value>,
    new: Option<&Value>,
    target: &str,
    ctx: &mut DiffCtx,
) {
    match (old, new) {
        (None, None) => {}
        (None, Some(_)) => ctx.push_additive(target, "outputSchema added".to_string()),
        (Some(_), None) => {
            let mut breaking = false;
            ctx.push_schema_break(
                target,
                "outputSchema was removed".to_string(),
                &mut breaking,
            );
        }
        (Some(old_schema), Some(new_schema)) if old_schema != new_schema => {
            let mut breaking = false;
            diff_output_schema(
                old_schema,
                new_schema,
                "outputSchema",
                target,
                0,
                &mut breaking,
                ctx,
            );
            if !breaking {
                ctx.push_additive(target, "outputSchema extended compatibly".to_string());
            }
        }
        (Some(_), Some(_)) => {}
    }
}

fn diff_output_schema(
    old: &Value,
    new: &Value,
    path: &str,
    target: &str,
    depth: usize,
    breaking: &mut bool,
    ctx: &mut DiffCtx,
) {
    if depth > MAX_SCHEMA_DEPTH || old == new {
        return;
    }

    let old_required = required_keys(old);
    let new_required = required_keys(new);
    for key in old_required.difference(&new_required) {
        ctx.push_schema_break(
            target,
            format!("outputSchema dropped required field guarantee `{key}` at `{path}`"),
            breaking,
        );
    }

    match (old.get("type"), new.get("type")) {
        (Some(_), None) => {
            ctx.push_schema_break(
                target,
                format!("outputSchema removed JSON Schema type guarantee at `{path}`"),
                breaking,
            );
        }
        (Some(old_ty), Some(new_ty)) if old_ty != new_ty => {
            ctx.push_schema_break(
                target,
                format!("outputSchema changed JSON Schema type at `{path}`"),
                breaking,
            );
        }
        _ => {}
    }

    if let (Some(Value::Array(old_enum)), Some(Value::Array(new_enum))) =
        (old.get("enum"), new.get("enum"))
        && new_enum.iter().any(|item| !old_enum.contains(item))
    {
        ctx.push_schema_break(
            target,
            format!("outputSchema widened enum values at `{path}`"),
            breaking,
        );
    }

    let old_props = property_map(old);
    let new_props = property_map(new);
    for (prop, old_def) in old_props {
        let child_path = format!("{path}.properties.{prop}");
        match new_props.get(prop) {
            None => {
                ctx.push_schema_break(
                    target,
                    format!("outputSchema removed property `{prop}` at `{child_path}`"),
                    breaking,
                );
            }
            Some(new_def) => {
                diff_output_schema(
                    old_def,
                    new_def,
                    &child_path,
                    target,
                    depth + 1,
                    breaking,
                    ctx,
                );
            }
        }
    }

    if let (Some(old_items), Some(new_items)) = (old.get("items"), new.get("items"))
        && old_items.is_object()
        && new_items.is_object()
    {
        diff_output_schema(
            old_items,
            new_items,
            &format!("{path}.items"),
            target,
            depth + 1,
            breaking,
            ctx,
        );
    }
}

fn check_input_enum_narrowing(
    old: &Value,
    new: &Value,
    path: &str,
    target: &str,
    breaking: &mut bool,
    ctx: &mut DiffCtx,
) {
    match (old.get("enum"), new.get("enum")) {
        (None, Some(_)) => {
            ctx.push_schema_break(
                target,
                format!("restricted input values with new enum at `{path}`"),
                breaking,
            );
        }
        (Some(Value::Array(old_vals)), Some(Value::Array(new_vals)))
            if old_vals.iter().any(|item| !new_vals.contains(item)) =>
        {
            ctx.push_schema_break(
                target,
                format!("removed allowed enum value at `{path}`"),
                breaking,
            );
        }
        _ => {}
    }
}

fn check_input_constraints(
    old: &Value,
    new: &Value,
    path: &str,
    target: &str,
    breaking: &mut bool,
    ctx: &mut DiffCtx,
) {
    let old_add = old.get("additionalProperties").and_then(Value::as_bool);
    let new_add = new.get("additionalProperties").and_then(Value::as_bool);
    if old_add != Some(false) && new_add == Some(false) {
        ctx.push_schema_break(
            target,
            format!("tightened additionalProperties to false at `{path}`"),
            breaking,
        );
    }

    for min_key in ["minLength", "minimum", "minItems"] {
        if let (Some(a), Some(b)) = (
            old.get(min_key).and_then(Value::as_f64),
            new.get(min_key).and_then(Value::as_f64),
        ) && b > a
        {
            ctx.push_schema_break(
                target,
                format!("increased `{min_key}` from {a} to {b} at `{path}`"),
                breaking,
            );
        }
    }

    for max_key in ["maxLength", "maximum", "maxItems"] {
        if let (Some(a), Some(b)) = (
            old.get(max_key).and_then(Value::as_f64),
            new.get(max_key).and_then(Value::as_f64),
        ) && b < a
        {
            ctx.push_schema_break(
                target,
                format!("decreased `{max_key}` from {a} to {b} at `{path}`"),
                breaking,
            );
        }
    }
}

fn compare_annotations(
    old: Option<&ToolAnnotations>,
    new: Option<&ToolAnnotations>,
    target: &str,
    ctx: &mut DiffCtx,
) {
    if old == new {
        return;
    }

    let old_ro = old.and_then(|a| a.read_only_hint);
    let new_ro = new.and_then(|a| a.read_only_hint);
    let old_des = old.and_then(|a| a.destructive_hint);
    let new_des = new.and_then(|a| a.destructive_hint);
    let old_idem = old.and_then(|a| a.idempotent_hint);
    let new_idem = new.and_then(|a| a.idempotent_hint);
    let old_ow = old.and_then(|a| a.open_world_hint);
    let new_ow = new.and_then(|a| a.open_world_hint);

    let mut broke = false;
    if old_ro == Some(true) && new_ro != Some(true) {
        broke = true;
        ctx.push_surface_break(target, "readOnlyHint changed away from true".to_string());
    }
    if old_des != Some(true) && new_des == Some(true) {
        broke = true;
        ctx.push_surface_break(target, "destructiveHint became true".to_string());
    }
    if old_idem == Some(true) && new_idem == Some(false) {
        broke = true;
        ctx.push_surface_break(
            target,
            "idempotentHint changed from true to false".to_string(),
        );
    }
    if old_ow == Some(false) && new_ow == Some(true) {
        broke = true;
        ctx.push_surface_break(
            target,
            "openWorldHint changed from false to true".to_string(),
        );
    }

    if !broke {
        ctx.push_behavioral(target, "ToolAnnotations updated".to_string(), false);
    }
}

fn diff_resources(
    base: &[ResourceContract],
    head: &[ResourceContract],
    options: &DiffOptions,
    ctx: &mut DiffCtx,
) {
    let base_map: BTreeMap<&str, &ResourceContract> =
        base.iter().map(|r| (r.uri.as_str(), r)).collect();
    let head_map: BTreeMap<&str, &ResourceContract> =
        head.iter().map(|r| (r.uri.as_str(), r)).collect();

    for (uri, old_res) in &base_map {
        let target = format!("resource:{uri}");
        match head_map.get(uri) {
            None => ctx.push_surface_break(&target, format!("resource `{uri}` was removed")),
            Some(new_res) => {
                if old_res.mime_type.is_some() && old_res.mime_type != new_res.mime_type {
                    ctx.push_surface_break(&target, format!("resource `{uri}` changed mimeType"));
                }
                if old_res.name != new_res.name {
                    ctx.push_behavioral(&target, format!("resource `{uri}` renamed"), false);
                }
                if old_res.description != new_res.description {
                    ctx.push_behavioral(
                        &target,
                        "resource description text changed between snapshots".to_string(),
                        options.detect_description_drift,
                    );
                }
            }
        }
    }

    for uri in head_map.keys() {
        if !base_map.contains_key(uri) {
            ctx.push_additive(
                &format!("resource:{uri}"),
                format!("resource `{uri}` was added"),
            );
        }
    }
}

fn diff_prompts(
    base: &[PromptContract],
    head: &[PromptContract],
    options: &DiffOptions,
    ctx: &mut DiffCtx,
) {
    let base_map: BTreeMap<&str, &PromptContract> =
        base.iter().map(|p| (p.name.as_str(), p)).collect();
    let head_map: BTreeMap<&str, &PromptContract> =
        head.iter().map(|p| (p.name.as_str(), p)).collect();

    for (name, old_prompt) in &base_map {
        let target = format!("prompt:{name}");
        match head_map.get(name) {
            None => ctx.push_surface_break(&target, format!("prompt `{name}` was removed")),
            Some(new_prompt) => {
                let old_args: BTreeSet<&str> = old_prompt
                    .required_arguments
                    .iter()
                    .map(String::as_str)
                    .collect();
                let new_args: BTreeSet<&str> = new_prompt
                    .required_arguments
                    .iter()
                    .map(String::as_str)
                    .collect();
                for added in new_args.difference(&old_args) {
                    ctx.push_surface_break(
                        &target,
                        format!("prompt `{name}` added required argument `{added}`"),
                    );
                }
                if old_args.difference(&new_args).next().is_some() {
                    ctx.push_additive(
                        &target,
                        format!("prompt `{name}` relaxed required arguments"),
                    );
                }
                if old_prompt.description != new_prompt.description {
                    ctx.push_behavioral(
                        &target,
                        "prompt description text changed between snapshots".to_string(),
                        options.detect_description_drift,
                    );
                }
            }
        }
    }

    for name in head_map.keys() {
        if !base_map.contains_key(name) {
            ctx.push_additive(
                &format!("prompt:{name}"),
                format!("prompt `{name}` was added"),
            );
        }
    }
}

fn is_type_widening(old_ty: &Value, new_ty: &Value) -> bool {
    if old_ty == new_ty {
        return true;
    }
    match (old_ty, new_ty) {
        (Value::String(old_s), Value::Array(new_arr)) => {
            new_arr.iter().any(|v| v.as_str() == Some(old_s.as_str()))
        }
        (Value::Array(old_arr), Value::Array(new_arr)) => {
            old_arr.iter().all(|v| new_arr.contains(v))
        }
        _ => false,
    }
}

fn required_keys(schema: &Value) -> BTreeSet<String> {
    schema
        .get("required")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn property_map(schema: &Value) -> BTreeMap<&str, &Value> {
    schema
        .get("properties")
        .and_then(Value::as_object)
        .map(|map| map.iter().map(|(k, v)| (k.as_str(), v)).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::model::ServerIdentity;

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
