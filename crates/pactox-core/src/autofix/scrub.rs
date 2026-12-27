//! Metadata and JSON string scrubbing for ANSI escapes and invisible Unicode.

use serde_json::Value;

use crate::model::{
    ContractSnapshot, PromptContract, ResourceContract, ServerIdentity, ToolContract,
};
use crate::text_hygiene::scrub_ansi_and_unicode;

use super::AppliedFix;

const MAX_SCHEMA_DEPTH: usize = 64;

pub(crate) fn scrub_snapshot_metadata(fixed: &mut ContractSnapshot, fixes: &mut Vec<AppliedFix>) {
    scrub_server(&mut fixed.server, fixes);
    for tool in &mut fixed.tools {
        scrub_tool(tool, fixes);
    }
    for resource in &mut fixed.resources {
        scrub_resource(resource, fixes);
    }
    for prompt in &mut fixed.prompts {
        scrub_prompt(prompt, fixes);
    }
}

fn scrub_server(server: &mut ServerIdentity, fixes: &mut Vec<AppliedFix>) {
    let target = scrub_identifier(&mut server.name, "server", fixes);
    scrub_string(&mut server.version, &target, fixes);
    scrub_string(&mut server.protocol_version, &target, fixes);
}

fn scrub_tool(tool: &mut ToolContract, fixes: &mut Vec<AppliedFix>) {
    let target = scrub_identifier(&mut tool.name, "tool", fixes);
    scrub_string(&mut tool.description, &target, fixes);
    scrub_json(&mut tool.input_schema, &target, 0, fixes);
    if let Some(out_schema) = &mut tool.output_schema {
        scrub_json(out_schema, &target, 0, fixes);
    }
}

fn scrub_resource(resource: &mut ResourceContract, fixes: &mut Vec<AppliedFix>) {
    let target = scrub_identifier(&mut resource.uri, "resource", fixes);
    scrub_string(&mut resource.name, &target, fixes);
    if let Some(desc) = &mut resource.description {
        scrub_string(desc, &target, fixes);
    }
    if let Some(mime) = &mut resource.mime_type {
        scrub_string(mime, &target, fixes);
    }
}

fn scrub_prompt(prompt: &mut PromptContract, fixes: &mut Vec<AppliedFix>) {
    let target = scrub_identifier(&mut prompt.name, "prompt", fixes);
    if let Some(desc) = &mut prompt.description {
        scrub_string(desc, &target, fixes);
    }
    for arg in &mut prompt.required_arguments {
        scrub_string(arg, &target, fixes);
    }
}

fn scrub_identifier(value: &mut String, kind: &str, fixes: &mut Vec<AppliedFix>) -> String {
    let mut id_fixes = Vec::new();
    scrub_string(value, "", &mut id_fixes);
    let target = format!("{kind}:{value}");
    for mut fix in id_fixes {
        fix.target = target.clone();
        fixes.push(fix);
    }
    target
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
