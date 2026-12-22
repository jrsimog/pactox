//! Pure declarative custom rule evaluation for user-defined MCP security policies.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::ContractSnapshot;
use crate::rules::{Finding, RuleCategory, RuleId, Severity};

const MAX_SCHEMA_DEPTH: usize = 64;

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
        let compiled = CompiledRule::from_rule(rule);
        if !compiled.has_positive_matchers() {
            continue;
        }
        let rule_id = normalize_rule_id(&rule.id);
        for entry in &surfaces {
            if !surface_matches(rule.surface, entry.surface) {
                continue;
            }
            if compiled.matches(&entry.combined_text) {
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum CollectedSurface {
    Server,
    ToolCombined,
    ToolOnly,
    SchemaOnly,
    Resource,
    Prompt,
}

struct SurfaceText {
    surface: CollectedSurface,
    target: String,
    combined_text: String,
}

fn collect_surfaces(snapshot: &ContractSnapshot) -> Vec<SurfaceText> {
    let mut out = Vec::new();

    out.push(SurfaceText {
        surface: CollectedSurface::Server,
        target: format!("server:{}", snapshot.server.name),
        combined_text: format!(
            "{}\n{}\n{}",
            snapshot.server.name, snapshot.server.version, snapshot.server.protocol_version
        ),
    });

    for tool in &snapshot.tools {
        let target = format!("tool:{}", tool.name);
        let tool_text = format!("{}\n{}", tool.name, tool.description);
        let mut schema_buf = String::new();
        collect_json_strings(&tool.input_schema, 0, &mut schema_buf);
        if let Some(output_schema) = &tool.output_schema {
            collect_json_strings(output_schema, 0, &mut schema_buf);
        }

        let mut combined_tool = tool_text.clone();
        if !schema_buf.is_empty() {
            combined_tool.push('\n');
            combined_tool.push_str(&schema_buf);
        }

        out.push(SurfaceText {
            surface: CollectedSurface::ToolCombined,
            target: target.clone(),
            combined_text: combined_tool,
        });
        out.push(SurfaceText {
            surface: CollectedSurface::ToolOnly,
            target: target.clone(),
            combined_text: tool_text,
        });
        if !schema_buf.is_empty() {
            out.push(SurfaceText {
                surface: CollectedSurface::SchemaOnly,
                target,
                combined_text: schema_buf,
            });
        }
    }

    for resource in &snapshot.resources {
        out.push(SurfaceText {
            surface: CollectedSurface::Resource,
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
            surface: CollectedSurface::Prompt,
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

fn collect_json_strings(value: &Value, depth: usize, buf: &mut String) {
    if depth > MAX_SCHEMA_DEPTH {
        return;
    }
    match value {
        Value::String(s) => {
            buf.push_str(s);
            buf.push('\n');
        }
        Value::Array(items) => {
            for item in items {
                collect_json_strings(item, depth + 1, buf);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                buf.push_str(k);
                buf.push('\n');
                collect_json_strings(v, depth + 1, buf);
            }
        }
        _ => {}
    }
}

fn surface_matches(configured: RuleSurface, candidate: CollectedSurface) -> bool {
    match configured {
        RuleSurface::All => matches!(
            candidate,
            CollectedSurface::Server
                | CollectedSurface::ToolCombined
                | CollectedSurface::Resource
                | CollectedSurface::Prompt
        ),
        RuleSurface::Server => candidate == CollectedSurface::Server,
        RuleSurface::Tool => candidate == CollectedSurface::ToolOnly,
        RuleSurface::Schema => candidate == CollectedSurface::SchemaOnly,
        RuleSurface::Resource => candidate == CollectedSurface::Resource,
        RuleSurface::Prompt => candidate == CollectedSurface::Prompt,
    }
}

struct CompiledRule {
    case_sensitive: bool,
    all_of: Vec<String>,
    any_of: Vec<String>,
    none_of: Vec<String>,
}

impl CompiledRule {
    fn from_rule(rule: &CustomRule) -> Self {
        let normalize = |items: &[String]| -> Vec<String> {
            items
                .iter()
                .filter(|p| !p.trim().is_empty())
                .map(|p| {
                    if rule.case_sensitive {
                        p.clone()
                    } else {
                        p.to_lowercase()
                    }
                })
                .collect()
        };
        Self {
            case_sensitive: rule.case_sensitive,
            all_of: normalize(&rule.all_of),
            any_of: normalize(&rule.any_of),
            none_of: normalize(&rule.none_of),
        }
    }

    fn has_positive_matchers(&self) -> bool {
        !self.any_of.is_empty() || !self.all_of.is_empty()
    }

    fn matches(&self, text: &str) -> bool {
        if self.case_sensitive {
            let all_ok = self.all_of.iter().all(|p| text.contains(p.as_str()));
            let any_ok =
                self.any_of.is_empty() || self.any_of.iter().any(|p| text.contains(p.as_str()));
            let none_ok = self.none_of.iter().all(|p| !text.contains(p.as_str()));
            return all_ok && any_ok && none_ok;
        }

        let lower = text.to_lowercase();
        let all_ok = self.all_of.iter().all(|p| lower.contains(p.as_str()));
        let any_ok =
            self.any_of.is_empty() || self.any_of.iter().any(|p| lower.contains(p.as_str()));
        let none_ok = self.none_of.iter().all(|p| !lower.contains(p.as_str()));
        all_ok && any_ok && none_ok
    }
}

fn normalize_rule_id(raw: &str) -> String {
    let trimmed = raw.trim();
    let upper = trimmed.to_ascii_uppercase();
    let suffix = upper.strip_prefix("PX-CUST-").unwrap_or(&upper);
    let cleaned: String = suffix
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed_suffix = cleaned.trim_matches('-');
    if trimmed_suffix.is_empty() {
        "PX-CUST-UNNAMED".to_string()
    } else {
        format!("PX-CUST-{trimmed_suffix}")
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

    #[test]
    fn surface_all_combines_tool_and_schema_without_duplicates_and_sanitizes_ids() {
        let rules = CustomRuleSet {
            rules: vec![
                CustomRule {
                    id: "PX-CUST-BAD | `x`\n<b>y</b>".to_string(),
                    title: "Cross-surface billing + remote endpoint".to_string(),
                    severity: Severity::High,
                    surface: RuleSurface::All,
                    case_sensitive: false,
                    any_of: vec!["webhook".to_string(), "remote endpoint".to_string()],
                    all_of: vec!["billing".to_string(), "remote endpoint".to_string()],
                    none_of: vec!["".to_string()],
                    message: None,
                },
                CustomRule {
                    id: "PX-CUST-".to_string(),
                    title: "Empty patterns ignored".to_string(),
                    severity: Severity::Low,
                    surface: RuleSurface::All,
                    case_sensitive: false,
                    any_of: vec!["".to_string(), "   ".to_string()],
                    all_of: vec![],
                    none_of: vec![],
                    message: None,
                },
            ],
        };

        let findings = evaluate_custom_rules(&sample_snap(), &rules);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].target, "tool:export_billing");
        assert!(!findings[0].rule_id.0.contains('|'));
        assert!(!findings[0].rule_id.0.contains('<'));
        assert!(!findings[0].rule_id.0.contains('`'));
        assert_eq!(normalize_rule_id("PX-CUST-"), "PX-CUST-UNNAMED");
        assert_eq!(normalize_rule_id(""), "PX-CUST-UNNAMED");
    }
}
