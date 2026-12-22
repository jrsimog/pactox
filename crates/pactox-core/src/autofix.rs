//! Deterministic, safe autofixes for MCP contract snapshots.

use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::Value;

use crate::compat::Provider;
use crate::model::{ContractSnapshot, ToolAnnotations};
use crate::security::{is_suspicious_unicode_char, looks_mutating};

const MAX_SCHEMA_DEPTH: usize = 64;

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

    let mut name_fixes = Vec::new();
    scrub_string(&mut fixed.server.name, "", &mut name_fixes);
    let server_target = format!("server:{}", fixed.server.name);
    for mut fix in name_fixes {
        fix.target = server_target.clone();
        fixes.push(fix);
    }
    scrub_string(&mut fixed.server.version, &server_target, &mut fixes);
    scrub_string(
        &mut fixed.server.protocol_version,
        &server_target,
        &mut fixes,
    );

    for tool in &mut fixed.tools {
        let mut tool_name_fixes = Vec::new();
        scrub_string(&mut tool.name, "", &mut tool_name_fixes);
        let target = format!("tool:{}", tool.name);
        for mut fix in tool_name_fixes {
            fix.target = target.clone();
            fixes.push(fix);
        }
        scrub_string(&mut tool.description, &target, &mut fixes);
        scrub_json(&mut tool.input_schema, &target, 0, &mut fixes);
        if let Some(out_schema) = &mut tool.output_schema {
            scrub_json(out_schema, &target, 0, &mut fixes);
        }
    }

    for resource in &mut fixed.resources {
        let mut uri_fixes = Vec::new();
        scrub_string(&mut resource.uri, "", &mut uri_fixes);
        let target = format!("resource:{}", resource.uri);
        for mut fix in uri_fixes {
            fix.target = target.clone();
            fixes.push(fix);
        }
        scrub_string(&mut resource.name, &target, &mut fixes);
        if let Some(desc) = &mut resource.description {
            scrub_string(desc, &target, &mut fixes);
        }
        if let Some(mime) = &mut resource.mime_type {
            scrub_string(mime, &target, &mut fixes);
        }
    }

    for prompt in &mut fixed.prompts {
        let mut prompt_name_fixes = Vec::new();
        scrub_string(&mut prompt.name, "", &mut prompt_name_fixes);
        let target = format!("prompt:{}", prompt.name);
        for mut fix in prompt_name_fixes {
            fix.target = target.clone();
            fixes.push(fix);
        }
        if let Some(desc) = &mut prompt.description {
            scrub_string(desc, &target, &mut fixes);
        }
        for arg in &mut prompt.required_arguments {
            scrub_string(arg, &target, &mut fixes);
        }
    }

    dedup_by_key(&mut fixed.tools, |t| t.name.clone(), "tool", &mut fixes);
    dedup_by_key(
        &mut fixed.resources,
        |r| r.uri.clone(),
        "resource",
        &mut fixes,
    );
    dedup_by_key(&mut fixed.prompts, |p| p.name.clone(), "prompt", &mut fixes);

    let enforce_openai_strict =
        providers.contains(&Provider::OpenAiStrict) && !providers.contains(&Provider::Gemini);
    let strip_gemini_add_props = providers.contains(&Provider::Gemini);

    for tool in &mut fixed.tools {
        let target = format!("tool:{}", tool.name);

        fix_schema_node(
            &mut tool.input_schema,
            "inputSchema",
            &target,
            strip_gemini_add_props,
            enforce_openai_strict,
            0,
            &mut fixes,
        );
        if let Some(out_schema) = &mut tool.output_schema {
            fix_schema_node(
                out_schema,
                "outputSchema",
                &target,
                strip_gemini_add_props,
                enforce_openai_strict,
                0,
                &mut fixes,
            );
        }

        if looks_mutating(&tool.name) {
            match &mut tool.annotations {
                Some(ann) if ann.read_only_hint == Some(true) => {
                    ann.read_only_hint = Some(false);
                    if ann.destructive_hint.is_none() {
                        ann.destructive_hint = Some(true);
                    }
                    fixes.push(AppliedFix {
                        rule_id: "PX-ANN-001".to_string(),
                        target: target.clone(),
                        description: "changed contradictory readOnlyHint from true to false"
                            .to_string(),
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
                        target: target.clone(),
                        description:
                            "added default ToolAnnotations (readOnlyHint: false, destructiveHint: true)"
                                .to_string(),
                    });
                }
                Some(_) => {}
            }
        }
    }

    FixReport {
        snapshot: fixed.canonicalized(),
        fixes,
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

pub(crate) fn scrub_ansi_and_unicode(text: &str) -> (String, bool, bool) {
    let mut had_unicode = false;
    let mut had_ansi = false;
    let mut no_string_terminator = false;
    let mut cleaned = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            had_ansi = true;
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    while let Some(&c) = chars.peek() {
                        if ('0'..='?').contains(&c) {
                            let _ = chars.next();
                        } else {
                            break;
                        }
                    }
                    while let Some(&c) = chars.peek() {
                        if ('!'..='/').contains(&c) {
                            let _ = chars.next();
                        } else {
                            break;
                        }
                    }
                    if let Some(&c) = chars.peek()
                        && ('@'..='~').contains(&c)
                    {
                        let _ = chars.next();
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    if !no_string_terminator {
                        let mut lookahead = chars.clone();
                        let _ = lookahead.next();
                        let mut found_terminator = false;
                        let mut inner_unicode = false;
                        while let Some(seq) = lookahead.next() {
                            if seq == '\x07' {
                                found_terminator = true;
                                break;
                            }
                            if seq == '\x1b' && lookahead.peek() == Some(&'\\') {
                                let _ = lookahead.next();
                                found_terminator = true;
                                break;
                            }
                            if is_suspicious_unicode_char(seq) {
                                inner_unicode = true;
                            }
                        }
                        if found_terminator {
                            chars = lookahead;
                            if inner_unicode {
                                had_unicode = true;
                            }
                        } else {
                            no_string_terminator = true;
                        }
                    }
                }
                Some('(' | ')' | '*' | '+') => {
                    let _ = chars.next();
                    if let Some(&c) = chars.peek()
                        && (' '..='~').contains(&c)
                    {
                        let _ = chars.next();
                    }
                }
                Some(c) if ('0'..='~').contains(&c) => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        if is_suspicious_unicode_char(ch) {
            had_unicode = true;
            continue;
        }
        cleaned.push(ch);
    }

    (cleaned, had_unicode, had_ansi)
}

pub(crate) fn strip_invisible_and_csi(text: &str) -> String {
    let mut cleaned = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    while let Some(&c) = chars.peek() {
                        if ('0'..='?').contains(&c) {
                            let _ = chars.next();
                        } else {
                            break;
                        }
                    }
                    while let Some(&c) = chars.peek() {
                        if ('!'..='/').contains(&c) {
                            let _ = chars.next();
                        } else {
                            break;
                        }
                    }
                    if let Some(&c) = chars.peek()
                        && ('@'..='~').contains(&c)
                    {
                        let _ = chars.next();
                    }
                }
                Some('(' | ')' | '*' | '+') => {
                    let _ = chars.next();
                    if let Some(&c) = chars.peek()
                        && (' '..='~').contains(&c)
                    {
                        let _ = chars.next();
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                }
                Some(c) if ('0'..='~').contains(&c) => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        if ch == '\x07' || is_suspicious_unicode_char(ch) {
            continue;
        }
        cleaned.push(ch);
    }

    cleaned
}

fn scrub_string(text: &mut String, target: &str, fixes: &mut Vec<AppliedFix>) {
    let (cleaned, had_unicode, had_ansi) = scrub_ansi_and_unicode(text);

    if had_unicode || had_ansi {
        *text = cleaned;
        if had_unicode {
            fixes.push(AppliedFix {
                rule_id: "PX-SEC-001".to_string(),
                target: target.to_string(),
                description: "stripped invisible Unicode control/tag characters".to_string(),
            });
        }
        if had_ansi {
            fixes.push(AppliedFix {
                rule_id: "PX-SEC-002".to_string(),
                target: target.to_string(),
                description: "stripped raw ANSI escape sequences".to_string(),
            });
        }
    }
}

fn scrub_json(value: &mut Value, target: &str, depth: usize, fixes: &mut Vec<AppliedFix>) {
    if depth > MAX_SCHEMA_DEPTH {
        return;
    }
    match value {
        Value::String(s) => scrub_string(s, target, fixes),
        Value::Array(items) => {
            for item in items {
                scrub_json(item, target, depth + 1, fixes);
            }
        }
        Value::Object(map) => {
            let old = std::mem::take(map);
            let mut dirty_entries = Vec::new();
            for (mut k, mut v) in old {
                let mut key_fixes = Vec::new();
                scrub_string(&mut k, target, &mut key_fixes);
                scrub_json(&mut v, target, depth + 1, fixes);
                if key_fixes.is_empty() {
                    map.insert(k, v);
                } else {
                    fixes.extend(key_fixes);
                    dirty_entries.push((k, v));
                }
            }
            for (k, v) in dirty_entries {
                map.entry(k).or_insert(v);
            }
        }
        _ => {}
    }
}

fn fix_schema_node(
    schema: &mut Value,
    path: &str,
    target: &str,
    strip_gemini_add_props: bool,
    enforce_openai_strict: bool,
    depth: usize,
    fixes: &mut Vec<AppliedFix>,
) {
    if depth > MAX_SCHEMA_DEPTH {
        return;
    }
    let Some(map) = schema.as_object_mut() else {
        return;
    };

    let prop_keys: BTreeSet<String> = map
        .get("properties")
        .and_then(Value::as_object)
        .map(|props| props.keys().cloned().collect())
        .unwrap_or_default();

    if let Some(Value::Array(required)) = map.get_mut("required") {
        let mut removed = Vec::new();
        let mut seen = BTreeSet::new();
        let mut deduped = 0usize;
        required.retain(|item| match item.as_str() {
            Some(key) if prop_keys.contains(key) => {
                if seen.insert(key.to_string()) {
                    true
                } else {
                    deduped += 1;
                    false
                }
            }
            Some(key) => {
                removed.push(key.to_string());
                false
            }
            None => true,
        });
        for key in removed {
            fixes.push(AppliedFix {
                rule_id: "PX-CMP-001".to_string(),
                target: target.to_string(),
                description: format!("removed dangling required key `{key}` at `{path}`"),
            });
        }
        if deduped > 0 {
            fixes.push(AppliedFix {
                rule_id: "PX-CMP-001".to_string(),
                target: target.to_string(),
                description: format!("removed {deduped} duplicate required key(s) at `{path}`"),
            });
        }
    }

    if strip_gemini_add_props && map.remove("additionalProperties").is_some() {
        fixes.push(AppliedFix {
            rule_id: "PX-CMP-003".to_string(),
            target: target.to_string(),
            description: format!("removed Gemini-incompatible `additionalProperties` at `{path}`"),
        });
    } else if enforce_openai_strict {
        let is_obj = match map.get("type") {
            Some(Value::String(s)) => s == "object",
            Some(Value::Array(items)) => items.iter().any(|v| v.as_str() == Some("object")),
            Some(_) => false,
            None => map.contains_key("properties"),
        };
        if is_obj && map.get("additionalProperties").and_then(Value::as_bool) != Some(false) {
            map.insert("additionalProperties".to_string(), Value::Bool(false));
            fixes.push(AppliedFix {
                rule_id: "PX-CMP-003".to_string(),
                target: target.to_string(),
                description: format!("set `additionalProperties: false` at `{path}`"),
            });
        }
    }

    if let Some(add_props) = map.get_mut("additionalProperties")
        && add_props.is_object()
    {
        let child_path = format!("{path}.additionalProperties");
        fix_schema_node(
            add_props,
            &child_path,
            target,
            strip_gemini_add_props,
            enforce_openai_strict,
            depth + 1,
            fixes,
        );
    }

    for map_keyword in ["properties", "patternProperties", "$defs", "definitions"] {
        if let Some(Value::Object(entries)) = map.get_mut(map_keyword) {
            let keys: Vec<String> = entries.keys().cloned().collect();
            for key in keys {
                if let Some(child) = entries.get_mut(&key) {
                    let child_path = format!("{path}.{map_keyword}.{key}");
                    fix_schema_node(
                        child,
                        &child_path,
                        target,
                        strip_gemini_add_props,
                        enforce_openai_strict,
                        depth + 1,
                        fixes,
                    );
                }
            }
        }
    }

    if let Some(items) = map.get_mut("items") {
        match items {
            Value::Object(_) => {
                let child_path = format!("{path}.items");
                fix_schema_node(
                    items,
                    &child_path,
                    target,
                    strip_gemini_add_props,
                    enforce_openai_strict,
                    depth + 1,
                    fixes,
                );
            }
            Value::Array(list) => {
                for (idx, child) in list.iter_mut().enumerate() {
                    let child_path = format!("{path}.items[{idx}]");
                    fix_schema_node(
                        child,
                        &child_path,
                        target,
                        strip_gemini_add_props,
                        enforce_openai_strict,
                        depth + 1,
                        fixes,
                    );
                }
            }
            _ => {}
        }
    }

    for array_keyword in ["prefixItems", "anyOf", "oneOf", "allOf"] {
        if let Some(Value::Array(list)) = map.get_mut(array_keyword) {
            for (idx, child) in list.iter_mut().enumerate() {
                let child_path = format!("{path}.{array_keyword}[{idx}]");
                fix_schema_node(
                    child,
                    &child_path,
                    target,
                    strip_gemini_add_props,
                    enforce_openai_strict,
                    depth + 1,
                    fixes,
                );
            }
        }
    }

    for single_keyword in ["not", "if", "then", "else"] {
        if let Some(child) = map.get_mut(single_keyword) {
            let child_path = format!("{path}.{single_keyword}");
            fix_schema_node(
                child,
                &child_path,
                target,
                strip_gemini_add_props,
                enforce_openai_strict,
                depth + 1,
                fixes,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::compat::check_compatibility;
    use crate::model::{ServerIdentity, ToolContract};
    use crate::security::scan_security;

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
