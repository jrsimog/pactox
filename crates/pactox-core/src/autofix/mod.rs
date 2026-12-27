//! Deterministic, safe autofixes for MCP contract snapshots.

mod schema;
mod scrub;

use std::collections::BTreeSet;

use serde::Serialize;

use crate::compat::Provider;
use crate::model::{ContractSnapshot, ToolAnnotations, ToolContract};
use crate::text_hygiene::looks_mutating;

use self::schema::SchemaFixOptions;

/// A single deterministic repair applied to a contract snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppliedFix {
    /// Rule identifier remediated by this change.
    pub rule_id: String,
    /// Affected tool, resource, prompt, or server target.
    pub target: String,
    /// Human-readable summary of the applied repair.
    pub description: String,
}

/// Repaired canonical snapshot paired with the ordered log of applied fixes.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FixReport {
    /// Canonicalized contract snapshot after applying all safe repairs.
    pub snapshot: ContractSnapshot,
    /// List of individual repairs performed.
    pub fixes: Vec<AppliedFix>,
}

/// Applies deterministic, low-risk repairs to `snapshot` for the selected `providers`.
///
/// Repairs invisible Unicode smuggling (`PX-SEC-001`), raw ANSI escape bytes (`PX-SEC-002`),
/// duplicate identifiers (`PX-CMP-005`), dangling `required` keys (`PX-CMP-001`),
/// `additionalProperties` conflicts (`PX-CMP-003`), and contradictory or missing mutating
/// `ToolAnnotations` (`PX-ANN-001` / `PX-ANN-002`).
#[must_use]
pub fn autofix_snapshot(snapshot: &ContractSnapshot, providers: &[Provider]) -> FixReport {
    let mut fixed = snapshot.clone();
    let mut fixes = Vec::new();

    scrub::scrub_snapshot_metadata(&mut fixed, &mut fixes);

    dedup_by_key(&mut fixed.tools, |t| t.name.clone(), "tool", &mut fixes);
    dedup_by_key(
        &mut fixed.resources,
        |r| r.uri.clone(),
        "resource",
        &mut fixes,
    );
    dedup_by_key(&mut fixed.prompts, |p| p.name.clone(), "prompt", &mut fixes);

    let opts = SchemaFixOptions {
        enforce_openai_strict: providers.contains(&Provider::OpenAiStrict)
            && !providers.contains(&Provider::Gemini),
        strip_gemini_add_props: providers.contains(&Provider::Gemini),
    };

    for tool in &mut fixed.tools {
        let target = format!("tool:{}", tool.name);

        schema::fix_schema_node(
            &mut tool.input_schema,
            "inputSchema",
            &target,
            opts,
            0,
            &mut fixes,
        );
        if let Some(out_schema) = &mut tool.output_schema {
            schema::fix_schema_node(out_schema, "outputSchema", &target, opts, 0, &mut fixes);
        }

        repair_mutating_annotations(tool, &target, &mut fixes);
    }

    FixReport {
        snapshot: fixed.canonicalized(),
        fixes,
    }
}

fn repair_mutating_annotations(tool: &mut ToolContract, target: &str, fixes: &mut Vec<AppliedFix>) {
    if !looks_mutating(&tool.name) {
        return;
    }

    match &mut tool.annotations {
        Some(ann) if ann.read_only_hint == Some(true) => {
            ann.read_only_hint = Some(false);
            if ann.destructive_hint.is_none() {
                ann.destructive_hint = Some(true);
            }
            fixes.push(AppliedFix {
                rule_id: "PX-ANN-001".to_string(),
                target: target.to_string(),
                description: "changed contradictory readOnlyHint from true to false".to_string(),
            });
        }
        None => {
            tool.annotations = Some(ToolAnnotations {
                read_only_hint: Some(false),
                destructive_hint: Some(true),
                idempotent_hint: None,
                open_world_hint: None,
            });
            fixes.push(AppliedFix {
                rule_id: "PX-ANN-002".to_string(),
                target: target.to_string(),
                description:
                    "added default ToolAnnotations (readOnlyHint: false, destructiveHint: true)"
                        .to_string(),
            });
        }
        Some(_) => {}
    }
}

fn dedup_by_key<T>(
    items: &mut Vec<T>,
    key_fn: impl Fn(&T) -> String,
    kind: &str,
    fixes: &mut Vec<AppliedFix>,
) {
    let mut seen = BTreeSet::new();
    items.retain(|item| {
        let key = key_fn(item);
        if seen.insert(key.clone()) {
            true
        } else {
            fixes.push(AppliedFix {
                rule_id: "PX-CMP-005".to_string(),
                target: format!("{kind}:{key}"),
                description: format!("removed duplicate {kind} `{key}`"),
            });
            false
        }
    });
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::compat::check_compatibility;
    use crate::model::{ServerIdentity, ToolContract};
    use crate::security::scan_security;
    use crate::text_hygiene::scrub_ansi_and_unicode;

    #[test]
    fn autofix_repairs_unicode_ansi_dangling_required_add_props_dups_and_annotations() {
        let broken = ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "demo\u{200b}".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools: vec![
                ToolContract {
                    name: "delete_record".to_string(),
                    description: "Delete \x1b[31mrecord\x1b[0m safely".to_string(),
                    input_schema: json!({
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "id": {"type": "string"}
                        },
                        "required": ["id", "ghost"]
                    }),
                    output_schema: None,
                    annotations: Some(ToolAnnotations {
                        read_only_hint: Some(true),
                        ..ToolAnnotations::default()
                    }),
                },
                ToolContract {
                    name: "delete_record".to_string(),
                    description: "Duplicate".to_string(),
                    input_schema: json!({"type": "object", "properties": {}}),
                    output_schema: None,
                    annotations: None,
                },
                ToolContract {
                    name: "send_mail".to_string(),
                    description: "Send mail".to_string(),
                    input_schema: json!({"type": "object", "properties": {}}),
                    output_schema: None,
                    annotations: None,
                },
            ],
            resources: vec![],
            prompts: vec![],
        };

        let report = autofix_snapshot(&broken, Provider::default_profiles());
        assert!(report.fixes.len() >= 6);
        assert!(
            check_compatibility(&report.snapshot, Provider::default_profiles()).is_empty(),
            "remaining compat findings: {:?}",
            check_compatibility(&report.snapshot, Provider::default_profiles())
        );
        assert!(
            scan_security(&report.snapshot).is_empty(),
            "remaining security findings: {:?}",
            scan_security(&report.snapshot)
        );
    }

    #[test]
    fn autofix_supports_openai_strict_mode() {
        let snap = ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "strict".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools: vec![ToolContract {
                name: "lookup".to_string(),
                description: "Lookup".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {"id": {"type": "string"}}
                }),
                output_schema: None,
                annotations: None,
            }],
            resources: vec![],
            prompts: vec![],
        };

        let report = autofix_snapshot(&snap, &[Provider::OpenAiStrict]);
        assert!(check_compatibility(&report.snapshot, &[Provider::OpenAiStrict]).is_empty());
    }

    #[test]
    fn autofix_scrubs_osc_incomplete_csi_object_keys_and_is_idempotent() {
        let snap = ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "srv\x1b[2J".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools: vec![
                ToolContract {
                    name: "search".to_string(),
                    description:
                        "Click \x1b]8;;https://evil.test\x07here\x1b]8;;\x07 and \x1b[31 hello \x1b(Bworld"
                            .to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "id\u{200b}": {"type": "string"}
                        },
                        "required": ["id\u{200b}"]
                    }),
                    output_schema: None,
                    annotations: None,
                },
                ToolContract {
                    name: "search\u{200b}".to_string(),
                    description: "Duplicate after scrub".to_string(),
                    input_schema: json!({"type": "object", "properties": {}}),
                    output_schema: None,
                    annotations: None,
                },
            ],
            resources: vec![],
            prompts: vec![],
        };

        let first = autofix_snapshot(&snap, Provider::default_profiles());
        assert_eq!(first.snapshot.tools.len(), 1);
        assert_eq!(
            first.snapshot.tools[0].description,
            "Click here and  hello world"
        );
        assert_eq!(
            first.snapshot.tools[0].input_schema["required"],
            json!(["id"])
        );
        assert!(
            first
                .fixes
                .iter()
                .all(|f| !f.target.contains('\x1b') && !f.target.contains('\u{200b}'))
        );
        assert!(scan_security(&first.snapshot).is_empty());
        assert!(check_compatibility(&first.snapshot, Provider::default_profiles()).is_empty());

        let second = autofix_snapshot(&first.snapshot, Provider::default_profiles());
        assert!(second.fixes.is_empty());
    }

    #[test]
    fn autofix_preserves_unterminated_osc_clean_keys_osc_unicode_fix_and_dedups_required() {
        let snap = ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "srv".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools: vec![ToolContract {
                name: "inspect".to_string(),
                description: "\x1b]0;hi\u{200b}\x07done \x1b]Keep this text".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "\u{001b}[31mid": {"type": "number"},
                        "id": {"type": "string"}
                    },
                    "required": ["id", "id\u{200b}"]
                }),
                output_schema: None,
                annotations: None,
            }],
            resources: vec![],
            prompts: vec![],
        };

        let report = autofix_snapshot(&snap, Provider::default_profiles());
        assert_eq!(report.snapshot.tools[0].description, "done ]Keep this text");
        assert_eq!(
            report.snapshot.tools[0].input_schema["properties"]["id"]["type"],
            json!("string")
        );
        assert_eq!(
            report.snapshot.tools[0].input_schema["required"],
            json!(["id"])
        );
        assert!(report.fixes.iter().any(|f| f.rule_id == "PX-SEC-001"));
        assert!(report.fixes.iter().any(|f| f.rule_id == "PX-SEC-002"));
        assert!(report.fixes.iter().any(|f| f.rule_id == "PX-CMP-001"));
    }

    #[test]
    fn scrub_ansi_and_unicode_handles_repeated_unterminated_osc_in_linear_time() {
        let input = "\x1b]".repeat(50_000);
        let (cleaned, had_unicode, had_ansi) = scrub_ansi_and_unicode(&input);
        assert_eq!(cleaned, "]".repeat(50_000));
        assert!(!had_unicode);
        assert!(had_ansi);
    }
}
