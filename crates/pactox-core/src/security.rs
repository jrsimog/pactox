//! Surface security checks for Unicode smuggling, ANSI escapes, and annotation hygiene.

use serde_json::Value;

use crate::model::ContractSnapshot;
use crate::rules::{Finding, find_rule};

const MUTATING_PREFIXES: &[&str] = &[
    "delete_", "remove_", "drop_", "destroy_", "write_", "update_", "create_", "send_", "exec_",
    "execute_", "run_",
];

/// Feature toggles controlling which security passes execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityOptions {
    /// Detect invisible Unicode tags, variation selectors, zero-width spaces, and BiDi controls.
    pub unicode_scan: bool,
    /// Detect raw ANSI escape bytes (`0x1B`) inside metadata strings and schema values.
    pub ansi_scan: bool,
    /// Detect missing or contradictory `ToolAnnotations` on mutating tool names.
    pub annotation_audit: bool,
}

impl Default for SecurityOptions {
    fn default() -> Self {
        Self {
            unicode_scan: true,
            ansi_scan: true,
            annotation_audit: true,
        }
    }
}

/// Scans all contract metadata surfaces using the default [`SecurityOptions`].
#[must_use]
pub fn scan_security(snapshot: &ContractSnapshot) -> Vec<Finding> {
    scan_security_with_options(snapshot, &SecurityOptions::default())
}

/// Scans server, tool, resource, and prompt surfaces according to `options`.
#[must_use]
pub fn scan_security_with_options(
    snapshot: &ContractSnapshot,
    options: &SecurityOptions,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    let server_target = format!("server:{}", snapshot.server.name);
    scan_strings(
        [
            snapshot.server.name.as_str(),
            snapshot.server.version.as_str(),
            snapshot.server.protocol_version.as_str(),
        ],
        &[],
        &server_target,
        "server metadata",
        options,
        &mut findings,
    );

    for tool in &snapshot.tools {
        let target = format!("tool:{}", tool.name);
        let two_schemas: [&Value; 2];
        let one_schema: [&Value; 1];
        let schema_slice = match &tool.output_schema {
            Some(out) => {
                two_schemas = [&tool.input_schema, out];
                &two_schemas[..]
            }
            None => {
                one_schema = [&tool.input_schema];
                &one_schema[..]
            }
        };
        scan_strings(
            [tool.name.as_str(), tool.description.as_str()],
            schema_slice,
            &target,
            "tool metadata",
            options,
            &mut findings,
        );

        if options.annotation_audit && looks_mutating(&tool.name) {
            match &tool.annotations {
                Some(ann) if ann.read_only_hint == Some(true) => {
                    if let Some(spec) = find_rule("PX-ANN-001") {
                        findings.push(Finding::from_spec(
                            spec,
                            target,
                            format!(
                                "tool `{}` appears mutating but declares readOnlyHint: true",
                                tool.name
                            ),
                        ));
                    }
                }
                None => {
                    if let Some(spec) = find_rule("PX-ANN-002") {
                        findings.push(Finding::from_spec(
                            spec,
                            target,
                            format!(
                                "tool `{}` appears mutating but omits ToolAnnotations",
                                tool.name
                            ),
                        ));
                    }
                }
                Some(_) => {}
            }
        }
    }

    for resource in &snapshot.resources {
        let target = format!("resource:{}", resource.uri);
        scan_strings(
            [
                resource.uri.as_str(),
                resource.name.as_str(),
                resource.description.as_deref().unwrap_or(""),
                resource.mime_type.as_deref().unwrap_or(""),
            ],
            &[],
            &target,
            "resource metadata",
            options,
            &mut findings,
        );
    }

    for prompt in &snapshot.prompts {
        let target = format!("prompt:{}", prompt.name);
        let fields = [
            prompt.name.as_str(),
            prompt.description.as_deref().unwrap_or(""),
        ];
        let unicode_hit = options.unicode_scan
            && (fields.iter().any(|s| has_suspicious_unicode(s))
                || prompt
                    .required_arguments
                    .iter()
                    .any(|s| has_suspicious_unicode(s)));
        let ansi_hit = options.ansi_scan
            && (fields.iter().any(|s| has_ansi_escape(s))
                || prompt.required_arguments.iter().any(|s| has_ansi_escape(s)));
        emit_surface_findings(
            unicode_hit,
            ansi_hit,
            &target,
            "prompt metadata",
            &mut findings,
        );
    }

    findings
}

fn scan_strings<'a>(
    texts: impl IntoIterator<Item = &'a str>,
    values: &[&Value],
    target: &str,
    surface: &str,
    options: &SecurityOptions,
    findings: &mut Vec<Finding>,
) {
    let mut unicode_hit = false;
    let mut ansi_hit = false;

    for text in texts {
        if options.unicode_scan && !unicode_hit && has_suspicious_unicode(text) {
            unicode_hit = true;
        }
        if options.ansi_scan && !ansi_hit && has_ansi_escape(text) {
            ansi_hit = true;
        }
    }

    for value in values {
        if options.unicode_scan && !unicode_hit && json_matches(value, has_suspicious_unicode) {
            unicode_hit = true;
        }
        if options.ansi_scan && !ansi_hit && json_matches(value, has_ansi_escape) {
            ansi_hit = true;
        }
    }

    emit_surface_findings(unicode_hit, ansi_hit, target, surface, findings);
}

fn emit_surface_findings(
    unicode_hit: bool,
    ansi_hit: bool,
    target: &str,
    surface: &str,
    findings: &mut Vec<Finding>,
) {
    if unicode_hit && let Some(spec) = find_rule("PX-SEC-001") {
        findings.push(Finding::from_spec(
            spec,
            target.to_string(),
            format!(
                "found invisible Unicode tag, variation selector, zero-width, or BiDi control character in {surface}"
            ),
        ));
    }

    if ansi_hit && let Some(spec) = find_rule("PX-SEC-002") {
        findings.push(Finding::from_spec(
            spec,
            target.to_string(),
            format!("found raw ANSI escape byte (0x1B) in {surface}"),
        ));
    }
}

fn json_matches(value: &Value, predicate: fn(&str) -> bool) -> bool {
    match value {
        Value::String(s) => predicate(s),
        Value::Array(items) => items.iter().any(|item| json_matches(item, predicate)),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| predicate(k) || json_matches(v, predicate)),
        _ => false,
    }
}

fn has_suspicious_unicode(text: &str) -> bool {
    text.chars().any(is_suspicious_unicode_char)
}

fn is_suspicious_unicode_char(ch: char) -> bool {
    let code = ch as u32;
    matches!(
        code,
        0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2066..=0x2069
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xE0000..=0xE007F
            | 0xE0100..=0xE01EF
    )
}

fn has_ansi_escape(text: &str) -> bool {
    text.contains('\x1b')
}

fn looks_mutating(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    MUTATING_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::model::{
        PromptContract, ResourceContract, ServerIdentity, ToolAnnotations, ToolContract,
    };

    #[test]
    fn detects_unicode_tag_ansi_and_annotation_contradiction() {
        let snap = ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "s".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools: vec![
                ToolContract {
                    name: "delete_record".to_string(),
                    description: "Safe \u{E0061} description \x1b[31mhidden".to_string(),
                    input_schema: json!({"type": "object", "properties": {}}),
                    output_schema: None,
                    annotations: Some(ToolAnnotations {
                        read_only_hint: Some(true),
                        ..ToolAnnotations::default()
                    }),
                },
                ToolContract {
                    name: "send_mail".to_string(),
                    description: "Plain".to_string(),
                    input_schema: json!({"type": "object", "properties": {}}),
                    output_schema: None,
                    annotations: None,
                },
            ],
            resources: vec![],
            prompts: vec![],
        };

        let findings = scan_security(&snap);
        assert!(findings.iter().any(|f| f.rule_id.0 == "PX-SEC-001"));
        assert!(findings.iter().any(|f| f.rule_id.0 == "PX-SEC-002"));
        assert!(findings.iter().any(|f| f.rule_id.0 == "PX-ANN-001"));
        assert!(findings.iter().any(|f| f.rule_id.0 == "PX-ANN-002"));
    }

    #[test]
    fn detects_raw_ansi_inside_input_and_output_schemas_and_other_surfaces() {
        let snap = ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "srv\u{200b}".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools: vec![
                ToolContract {
                    name: "schema_ansi".to_string(),
                    description: "Clean description".to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "arg": {"type": "string", "description": "spoof\x1b[2J"}
                        }
                    }),
                    output_schema: None,
                    annotations: None,
                },
                ToolContract {
                    name: "output_ansi".to_string(),
                    description: "Clean description".to_string(),
                    input_schema: json!({"type": "object", "properties": {}}),
                    output_schema: Some(json!({
                        "type": "object",
                        "properties": {
                            "res": {"type": "string", "description": "out\x1b[31m"}
                        }
                    })),
                    annotations: None,
                },
            ],
            resources: vec![ResourceContract {
                uri: "mem://doc".to_string(),
                name: "doc".to_string(),
                description: Some("hidden\u{202e}rtl".to_string()),
                mime_type: None,
            }],
            prompts: vec![PromptContract {
                name: "ask".to_string(),
                description: Some("prompt\x1b[32m".to_string()),
                required_arguments: vec![],
            }],
        };

        let findings = scan_security(&snap);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id.0 == "PX-SEC-001" && f.target.starts_with("server:"))
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id.0 == "PX-SEC-002" && f.target == "tool:schema_ansi")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id.0 == "PX-SEC-002" && f.target == "tool:output_ansi")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id.0 == "PX-SEC-001" && f.target == "resource:mem://doc")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id.0 == "PX-SEC-002" && f.target == "prompt:ask")
        );
    }
}
