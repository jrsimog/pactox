//! Multi-provider JSON Schema compatibility checks for MCP clients and LLMs.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::CoreError;
use crate::model::ContractSnapshot;
use crate::rules::{Finding, find_rule};

const MAX_SCHEMA_DEPTH: usize = 64;

/// Supported LLM and IDE client compatibility profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Provider {
    /// Anthropic Claude / Claude Code.
    Claude,
    /// Google Gemini function declarations.
    Gemini,
    /// OpenAI standard function calling.
    OpenAi,
    /// OpenAI strict function calling requiring `additionalProperties: false` on objects.
    #[serde(rename = "openai-strict")]
    OpenAiStrict,
    /// Cursor IDE MCP client.
    Cursor,
    /// VS Code MCP client.
    VsCode,
}

impl Provider {
    /// Mutually satisfiable cross-provider profile set enabled by default.
    #[must_use]
    pub const fn default_profiles() -> &'static [Self] {
        &[
            Self::Claude,
            Self::Gemini,
            Self::OpenAi,
            Self::Cursor,
            Self::VsCode,
        ]
    }

    /// Every supported compatibility profile, including opt-in `openai-strict`.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Claude,
            Self::Gemini,
            Self::OpenAi,
            Self::OpenAiStrict,
            Self::Cursor,
            Self::VsCode,
        ]
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Claude => "claude",
            Self::Gemini => "gemini",
            Self::OpenAi => "openai",
            Self::OpenAiStrict => "openai-strict",
            Self::Cursor => "cursor",
            Self::VsCode => "vscode",
        };
        f.write_str(label)
    }
}

impl FromStr for Provider {
    type Err = CoreError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "claude" => Ok(Self::Claude),
            "gemini" => Ok(Self::Gemini),
            "openai" => Ok(Self::OpenAi),
            "openai-strict" | "openai_strict" => Ok(Self::OpenAiStrict),
            "cursor" => Ok(Self::Cursor),
            "vscode" => Ok(Self::VsCode),
            _ => Err(CoreError::InvalidProvider(value.to_string())),
        }
    }
}

/// Evaluates every tool, resource, and prompt identifier and schema against `providers`.
#[must_use]
pub fn check_compatibility(snapshot: &ContractSnapshot, providers: &[Provider]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let check_gemini = providers.contains(&Provider::Gemini);
    let check_openai_strict = providers.contains(&Provider::OpenAiStrict);

    check_duplicate_identifiers(
        snapshot.tools.iter().map(|t| t.name.as_str()),
        "tool",
        &mut findings,
    );
    check_duplicate_identifiers(
        snapshot.resources.iter().map(|r| r.uri.as_str()),
        "resource",
        &mut findings,
    );
    check_duplicate_identifiers(
        snapshot.prompts.iter().map(|p| p.name.as_str()),
        "prompt",
        &mut findings,
    );

    for tool in &snapshot.tools {
        let target = format!("tool:{}", tool.name);

        if !is_valid_tool_name(&tool.name)
            && let Some(spec) = find_rule("PX-CMP-004")
        {
            findings.push(Finding::from_spec(
                spec,
                target.clone(),
                format!(
                    "tool name `{}` must be 1..=64 chars matching [a-zA-Z0-9_-]",
                    tool.name
                ),
            ));
        }

        check_schema_root(
            &tool.input_schema,
            "inputSchema",
            &target,
            check_gemini,
            check_openai_strict,
            &mut findings,
        );

        if let Some(output_schema) = &tool.output_schema {
            check_schema_root(
                output_schema,
                "outputSchema",
                &target,
                check_gemini,
                check_openai_strict,
                &mut findings,
            );
        }
    }

    findings
}

fn check_duplicate_identifiers<'a>(
    ids: impl Iterator<Item = &'a str>,
    kind: &str,
    findings: &mut Vec<Finding>,
) {
    let mut seen = BTreeSet::new();
    let mut reported = BTreeSet::new();
    for id in ids {
        if !seen.insert(id)
            && reported.insert(id)
            && let Some(spec) = find_rule("PX-CMP-005")
        {
            findings.push(Finding::from_spec(
                spec,
                format!("{kind}:{id}"),
                format!("duplicate {kind} identifier `{id}` appears more than once in snapshot"),
            ));
        }
    }
}

fn check_schema_root(
    schema: &Value,
    root_name: &str,
    target: &str,
    check_gemini: bool,
    check_openai_strict: bool,
    findings: &mut Vec<Finding>,
) {
    let mut first_ref_path: Option<String> = None;
    let mut first_gemini_add_props: Option<String> = None;
    let mut first_openai_missing_add_props: Option<String> = None;

    walk_schema_nodes(schema, root_name, 0, &mut |node, path| {
        check_dangling_required(node, path, target, findings);

        let Some(map) = node.as_object() else {
            return;
        };

        if check_gemini && first_ref_path.is_none() && map.contains_key("$ref") {
            first_ref_path = Some(path.to_string());
        }

        if check_gemini
            && first_gemini_add_props.is_none()
            && map.contains_key("additionalProperties")
        {
            first_gemini_add_props = Some(path.to_string());
        }

        if check_openai_strict
            && first_openai_missing_add_props.is_none()
            && is_object_schema(node)
            && map.get("additionalProperties").and_then(Value::as_bool) != Some(false)
        {
            first_openai_missing_add_props = Some(path.to_string());
        }
    });

    if let Some(path) = first_ref_path
        && let Some(spec) = find_rule("PX-CMP-002")
    {
        findings.push(Finding::from_spec(
            spec,
            target.to_string(),
            format!("Gemini rejects `$ref` keywords inside tool schema (at `{path}`)"),
        ));
    }

    if let Some(path) = first_gemini_add_props
        && let Some(spec) = find_rule("PX-CMP-003")
    {
        findings.push(Finding::from_spec(
            spec,
            target.to_string(),
            format!("Gemini rejects `additionalProperties` inside tool schema (at `{path}`)"),
        ));
    }

    if let Some(path) = first_openai_missing_add_props
        && let Some(spec) = find_rule("PX-CMP-003")
    {
        findings.push(Finding::from_spec(
            spec,
            target.to_string(),
            format!(
                "OpenAI strict mode requires `additionalProperties: false` on object schema (at `{path}`)"
            ),
        ));
    }
}

fn walk_schema_nodes(
    schema: &Value,
    path: &str,
    depth: usize,
    visitor: &mut impl FnMut(&Value, &str),
) {
    if depth > MAX_SCHEMA_DEPTH {
        return;
    }
    let Some(map) = schema.as_object() else {
        return;
    };

    visitor(schema, path);

    for map_keyword in ["properties", "patternProperties", "$defs", "definitions"] {
        if let Some(Value::Object(entries)) = map.get(map_keyword) {
            for (key, child) in entries {
                let child_path = format!("{path}.{map_keyword}.{key}");
                walk_schema_nodes(child, &child_path, depth + 1, visitor);
            }
        }
    }

    if let Some(add_props) = map.get("additionalProperties")
        && add_props.is_object()
    {
        let child_path = format!("{path}.additionalProperties");
        walk_schema_nodes(add_props, &child_path, depth + 1, visitor);
    }

    if let Some(items) = map.get("items") {
        match items {
            Value::Object(_) => {
                let child_path = format!("{path}.items");
                walk_schema_nodes(items, &child_path, depth + 1, visitor);
            }
            Value::Array(list) => {
                for (idx, child) in list.iter().enumerate() {
                    let child_path = format!("{path}.items[{idx}]");
                    walk_schema_nodes(child, &child_path, depth + 1, visitor);
                }
            }
            _ => {}
        }
    }

    for array_keyword in ["prefixItems", "anyOf", "oneOf", "allOf"] {
        if let Some(Value::Array(list)) = map.get(array_keyword) {
            for (idx, child) in list.iter().enumerate() {
                let child_path = format!("{path}.{array_keyword}[{idx}]");
                walk_schema_nodes(child, &child_path, depth + 1, visitor);
            }
        }
    }

    for single_keyword in ["not", "if", "then", "else"] {
        if let Some(child) = map.get(single_keyword) {
            let child_path = format!("{path}.{single_keyword}");
            walk_schema_nodes(child, &child_path, depth + 1, visitor);
        }
    }
}

fn is_valid_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_object_schema(schema: &Value) -> bool {
    let Some(map) = schema.as_object() else {
        return false;
    };
    if let Some(ty) = map.get("type") {
        return match ty {
            Value::String(s) => s == "object",
            Value::Array(items) => items.iter().any(|v| v.as_str() == Some("object")),
            _ => false,
        };
    }
    map.contains_key("properties")
}

fn check_dangling_required(schema: &Value, path: &str, target: &str, findings: &mut Vec<Finding>) {
    let Some(required) = schema.get("required").and_then(Value::as_array) else {
        return;
    };
    let props = schema.get("properties").and_then(Value::as_object);
    for key in required.iter().filter_map(Value::as_str) {
        let defined = props.is_some_and(|map| map.contains_key(key));
        if !defined && let Some(spec) = find_rule("PX-CMP-001") {
            findings.push(Finding::from_spec(
                spec,
                target.to_string(),
                format!("required key `{key}` is missing from `{path}.properties`"),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::model::{PromptContract, ResourceContract, ServerIdentity, ToolContract};

    fn base_snapshot(tools: Vec<ToolContract>) -> ContractSnapshot {
        ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "s".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools,
            resources: vec![],
            prompts: vec![],
        }
    }

    #[test]
    fn clean_object_schema_passes_default_profiles_and_fails_openai_strict() {
        let snap = base_snapshot(vec![ToolContract {
            name: "search_notes".to_string(),
            description: "Search notes".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"]
            }),
            output_schema: None,
            annotations: None,
        }]);

        assert!(check_compatibility(&snap, Provider::default_profiles()).is_empty());

        let strict_findings = check_compatibility(&snap, &[Provider::OpenAiStrict]);
        assert_eq!(strict_findings.len(), 1);
        assert_eq!(strict_findings[0].rule_id.0, "PX-CMP-003");
    }

    #[test]
    fn flags_nested_and_output_schema_defects_and_duplicates() {
        let mut snap = base_snapshot(vec![
            ToolContract {
                name: "bad.name".to_string(),
                description: "test".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "nested": {
                            "type": "object",
                            "properties": {
                                "ref_node": {"$ref": "#/$defs/foo"},
                                "additionalProperties": {"type": "string"}
                            },
                            "required": ["missing_nested"]
                        }
                    },
                    "required": ["nested"]
                }),
                output_schema: Some(json!({
                    "type": "object",
                    "properties": {"ok": {"type": "boolean"}},
                    "required": ["missing_out"]
                })),
                annotations: None,
            },
            ToolContract {
                name: "bad.name".to_string(),
                description: "dup".to_string(),
                input_schema: json!({"type": "object", "properties": {}}),
                output_schema: None,
                annotations: None,
            },
        ]);
        snap.resources.push(ResourceContract {
            uri: "mem://a".to_string(),
            name: "a".to_string(),
            description: None,
            mime_type: None,
        });
        snap.resources.push(ResourceContract {
            uri: "mem://a".to_string(),
            name: "a2".to_string(),
            description: None,
            mime_type: None,
        });
        snap.prompts.push(PromptContract {
            name: "p".to_string(),
            description: None,
            required_arguments: vec![],
        });
        snap.prompts.push(PromptContract {
            name: "p".to_string(),
            description: None,
            required_arguments: vec![],
        });

        let findings = check_compatibility(&snap, Provider::default_profiles());
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id.0 == "PX-CMP-001" && f.message.contains("missing_nested"))
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id.0 == "PX-CMP-001" && f.message.contains("missing_out"))
        );
        assert!(findings.iter().any(|f| f.rule_id.0 == "PX-CMP-002"));
        assert!(!findings.iter().any(|f| f.rule_id.0 == "PX-CMP-003"));
        assert!(findings.iter().any(|f| f.rule_id.0 == "PX-CMP-004"));
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id.0 == "PX-CMP-005")
                .count(),
            3
        );
    }

    #[test]
    fn provider_from_str_accepts_openai_strict_aliases() {
        assert_eq!(
            Provider::from_str("openai-strict").unwrap(),
            Provider::OpenAiStrict
        );
        assert_eq!(
            Provider::from_str("OPENAI_STRICT").unwrap(),
            Provider::OpenAiStrict
        );
        assert_eq!(Provider::from_str("openai").unwrap(), Provider::OpenAi);
        assert!(Provider::from_str("unknown").is_err());
    }

    #[test]
    fn openai_strict_detects_missing_additional_properties_in_nested_object() {
        let snap = base_snapshot(vec![ToolContract {
            name: "nested_tool".to_string(),
            description: "Nested".to_string(),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {"id": {"type": "string"}}
                        }
                    }
                }
            }),
            output_schema: None,
            annotations: None,
        }]);

        let findings = check_compatibility(&snap, &[Provider::OpenAiStrict]);
        assert!(
            findings.iter().any(
                |f| f.rule_id.0 == "PX-CMP-003" && f.message.contains("properties.items.items")
            )
        );
    }
}
