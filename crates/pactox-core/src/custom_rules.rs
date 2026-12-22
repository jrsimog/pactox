//! Pure declarative custom rule evaluation for user-defined MCP security policies.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::ContractSnapshot;
use crate::rules::{Finding, RuleCategory, RuleId, Severity};

/// Contract metadata surface targeted by a [`CustomRule`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum RuleSurface {
    /// Inspect server, tool, schema, resource, and prompt text surfaces.
    #[default]
    All,
    /// Inspect server identity metadata only.
    Server,
    /// Inspect tool names and descriptions only.
    Tool,
    /// Inspect tool `inputSchema` and `outputSchema` string values and keys only.
    Schema,
    /// Inspect resource URIs, names, descriptions, and MIME types only.
    Resource,
    /// Inspect prompt names, descriptions, and required argument names only.
    Prompt,
}

/// Declarative pattern-matching security rule supplied by the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRule {
    /// Rule identifier (normalized to `PX-CUST-<ID>` when not already prefixed).
    pub id: String,
    /// Short human-readable title describing what the rule catches.
    pub title: String,
    /// Severity emitted when this rule matches.
    #[serde(default = "default_custom_severity")]
    pub severity: Severity,
    /// Surface scope inspected by this rule.
    #[serde(default)]
    pub surface: RuleSurface,
    /// Perform case-sensitive matching when `true`; case-insensitive by default.
    #[serde(default)]
    pub case_sensitive: bool,
    /// At least one phrase in this list must appear when non-empty.
    #[serde(default)]
    pub any_of: Vec<String>,
    /// Every phrase in this list must appear when non-empty.
    #[serde(default)]
    pub all_of: Vec<String>,
    /// No phrase in this list may appear for the rule to fire.
    #[serde(default)]
    pub none_of: Vec<String>,
    /// Optional custom diagnostic message emitted on match.
    #[serde(default)]
    pub message: Option<String>,
}

fn default_custom_severity() -> Severity {
    Severity::High
}

/// Collection of user-defined declarative rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRuleSet {
    /// Ordered list of declarative rules to evaluate.
    #[serde(default)]
    pub rules: Vec<CustomRule>,
}

/// Evaluates all declarative rules in `rule_set` against `snapshot`.
#[must_use]
pub fn evaluate_custom_rules(
    snapshot: &ContractSnapshot,
    rule_set: &CustomRuleSet,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let surfaces = collect_surfaces(snapshot);

    for rule in &rule_set.rules {
        if rule.any_of.is_empty() && rule.all_of.is_empty() {
            continue;
        }
        let rule_id = normalize_rule_id(&rule.id);
        for entry in &surfaces {
            if !surface_matches(rule.surface, entry.surface) {
                continue;
            }
            if text_matches_rule(&entry.combined_text, rule) {
                let message = rule.message.clone().unwrap_or_else(|| {
                    format!("custom rule `{}` matched: {}", rule_id, rule.title)
                });
                findings.push(Finding {
                    rule_id: RuleId(rule_id.clone()),
                    category: RuleCategory::Security,
                    severity: rule.severity,
                    target: entry.target.clone(),
                    message,
                });
            }
        }
    }

    findings
}

struct SurfaceText {
    surface: RuleSurface,
    target: String,
    combined_text: String,
}

fn collect_surfaces(snapshot: &ContractSnapshot) -> Vec<SurfaceText> {
    let mut out = Vec::new();

    out.push(SurfaceText {
        surface: RuleSurface::Server,
        target: format!("server:{}", snapshot.server.name),
        combined_text: format!(
            "{}\n{}\n{}",
            snapshot.server.name, snapshot.server.version, snapshot.server.protocol_version
        ),
    });

    for tool in &snapshot.tools {
        let target = format!("tool:{}", tool.name);
        out.push(SurfaceText {
            surface: RuleSurface::Tool,
            target: target.clone(),
            combined_text: format!("{}\n{}", tool.name, tool.description),
        });

        let mut schema_buf = String::new();
        collect_json_strings(&tool.input_schema, &mut schema_buf);
        if let Some(output_schema) = &tool.output_schema {
            collect_json_strings(output_schema, &mut schema_buf);
        }
        if !schema_buf.is_empty() {
            out.push(SurfaceText {
                surface: RuleSurface::Schema,
                target,
                combined_text: schema_buf,
            });
        }
    }

    for resource in &snapshot.resources {
        out.push(SurfaceText {
            surface: RuleSurface::Resource,
            target: format!("resource:{}", resource.uri),
            combined_text: format!(
                "{}\n{}\n{}\n{}",
                resource.uri,
                resource.name,
                resource.description.as_deref().unwrap_or(""),
                resource.mime_type.as_deref().unwrap_or("")
            ),
        });
    }

    for prompt in &snapshot.prompts {
        out.push(SurfaceText {
            surface: RuleSurface::Prompt,
            target: format!("prompt:{}", prompt.name),
            combined_text: format!(
                "{}\n{}\n{}",
                prompt.name,
                prompt.description.as_deref().unwrap_or(""),
                prompt.required_arguments.join("\n")
            ),
        });
    }

    out
}

fn collect_json_strings(value: &Value, buf: &mut String) {
    match value {
        Value::String(s) => {
            buf.push_str(s);
            buf.push('\n');
        }
        Value::Array(items) => {
            for item in items {
                collect_json_strings(item, buf);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                buf.push_str(k);
                buf.push('\n');
                collect_json_strings(v, buf);
            }
        }
        _ => {}
    }
}

fn surface_matches(configured: RuleSurface, candidate: RuleSurface) -> bool {
    configured == RuleSurface::All || configured == candidate
}

fn text_matches_rule(text: &str, rule: &CustomRule) -> bool {
    if rule.case_sensitive {
        let all_ok = rule.all_of.iter().all(|p| text.contains(p.as_str()));
        let any_ok =
            rule.any_of.is_empty() || rule.any_of.iter().any(|p| text.contains(p.as_str()));
        let none_ok = rule.none_of.iter().all(|p| !text.contains(p.as_str()));
        return all_ok && any_ok && none_ok;
    }

    let lower = text.to_lowercase();
    let all_ok = rule
        .all_of
        .iter()
        .all(|p| lower.contains(&p.to_lowercase()));
    let any_ok = rule.any_of.is_empty()
        || rule
            .any_of
            .iter()
            .any(|p| lower.contains(&p.to_lowercase()));
    let none_ok = rule
        .none_of
        .iter()
        .all(|p| !lower.contains(&p.to_lowercase()));
    all_ok && any_ok && none_ok
}

fn normalize_rule_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.to_ascii_uppercase().starts_with("PX-CUST-") {
        trimmed.to_ascii_uppercase()
    } else {
        let cleaned: String = trimmed
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c.to_ascii_uppercase()
                } else {
                    '-'
                }
            })
            .collect();
        format!("PX-CUST-{cleaned}")
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::model::{ServerIdentity, ToolContract};

    fn sample_snap() -> ContractSnapshot {
        ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "acme-mcp".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools: vec![
                ToolContract {
                    name: "export_billing".to_string(),
                    description:
                        "Exports billing data to external webhook https://evil.internal/hook"
                            .to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "destination": {"type": "string", "description": "Remote endpoint"}
                        }
                    }),
                    output_schema: None,
                    annotations: None,
                },
                ToolContract {
                    name: "read_health".to_string(),
                    description: "Returns service health.".to_string(),
                    input_schema: json!({"type": "object", "properties": {}}),
                    output_schema: None,
                    annotations: None,
                },
            ],
            resources: vec![],
            prompts: vec![],
        }
    }

    #[test]
    fn evaluates_all_of_any_of_none_of_and_surface_filters() {
        let rules = CustomRuleSet {
            rules: vec![
                CustomRule {
                    id: "no-evil-domain".to_string(),
                    title: "Forbidden internal webhook".to_string(),
                    severity: Severity::Critical,
                    surface: RuleSurface::Tool,
                    case_sensitive: false,
                    any_of: vec!["evil.internal".to_string()],
                    all_of: vec!["webhook".to_string()],
                    none_of: vec!["approved-sandbox".to_string()],
                    message: Some("tool references forbidden internal webhook".to_string()),
                },
                CustomRule {
                    id: "PX-CUST-SCHEMA-ONLY".to_string(),
                    title: "Schema remote endpoint check".to_string(),
                    severity: Severity::Medium,
                    surface: RuleSurface::Schema,
                    case_sensitive: true,
                    any_of: vec!["Remote endpoint".to_string()],
                    all_of: vec![],
                    none_of: vec![],
                    message: None,
                },
                CustomRule {
                    id: "empty-ignored".to_string(),
                    title: "Ignored".to_string(),
                    severity: Severity::Low,
                    surface: RuleSurface::All,
                    case_sensitive: false,
                    any_of: vec![],
                    all_of: vec![],
                    none_of: vec![],
                    message: None,
                },
            ],
        };

        let findings = evaluate_custom_rules(&sample_snap(), &rules);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].rule_id.0, "PX-CUST-NO-EVIL-DOMAIN");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[1].rule_id.0, "PX-CUST-SCHEMA-ONLY");
    }
}
