//! Deterministic JSON Schema repairs for provider compatibility rules.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use super::AppliedFix;

const MAX_SCHEMA_DEPTH: usize = 64;

#[derive(Clone, Copy)]
pub(crate) struct SchemaFixOptions {
    pub(crate) strip_gemini_add_props: bool,
    pub(crate) enforce_openai_strict: bool,
}

pub(crate) fn fix_schema_node(
    schema: &mut Value,
    path: &str,
    target: &str,
    opts: SchemaFixOptions,
    depth: usize,
    fixes: &mut Vec<AppliedFix>,
) {
    if depth > MAX_SCHEMA_DEPTH {
        return;
    }
    let Some(map) = schema.as_object_mut() else {
        return;
    };

    fix_required_keys(map, path, target, fixes);
    fix_additional_properties(map, path, target, opts, fixes);
    fix_child_schemas(map, path, target, opts, depth, fixes);
}

fn fix_required_keys(
    map: &mut Map<String, Value>,
    path: &str,
    target: &str,
    fixes: &mut Vec<AppliedFix>,
) {
    let prop_keys: BTreeSet<String> = map
        .get("properties")
        .and_then(Value::as_object)
        .map(|props| props.keys().cloned().collect())
        .unwrap_or_default();

    let Some(Value::Array(required)) = map.get_mut("required") else {
        return;
    };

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

fn fix_additional_properties(
    map: &mut Map<String, Value>,
    path: &str,
    target: &str,
    opts: SchemaFixOptions,
    fixes: &mut Vec<AppliedFix>,
) {
    if opts.strip_gemini_add_props && map.remove("additionalProperties").is_some() {
        fixes.push(AppliedFix {
            rule_id: "PX-CMP-003".to_string(),
            target: target.to_string(),
            description: format!("removed Gemini-incompatible `additionalProperties` at `{path}`"),
        });
    } else if opts.enforce_openai_strict {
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
}

fn fix_child_schemas(
    map: &mut Map<String, Value>,
    path: &str,
    target: &str,
    opts: SchemaFixOptions,
    depth: usize,
    fixes: &mut Vec<AppliedFix>,
) {
    if let Some(add_props) = map.get_mut("additionalProperties")
        && add_props.is_object()
    {
        let child_path = format!("{path}.additionalProperties");
        fix_schema_node(add_props, &child_path, target, opts, depth + 1, fixes);
    }

    for map_keyword in ["properties", "patternProperties", "$defs", "definitions"] {
        if let Some(Value::Object(entries)) = map.get_mut(map_keyword) {
            let keys: Vec<String> = entries.keys().cloned().collect();
            for key in keys {
                if let Some(child) = entries.get_mut(&key) {
                    let child_path = format!("{path}.{map_keyword}.{key}");
                    fix_schema_node(child, &child_path, target, opts, depth + 1, fixes);
                }
            }
        }
    }

    fix_items_keyword(map, path, target, opts, depth, fixes);

    for array_keyword in ["prefixItems", "anyOf", "oneOf", "allOf"] {
        if let Some(Value::Array(list)) = map.get_mut(array_keyword) {
            for (idx, child) in list.iter_mut().enumerate() {
                let child_path = format!("{path}.{array_keyword}[{idx}]");
                fix_schema_node(child, &child_path, target, opts, depth + 1, fixes);
            }
        }
    }

    for single_keyword in ["not", "if", "then", "else"] {
        if let Some(child) = map.get_mut(single_keyword) {
            let child_path = format!("{path}.{single_keyword}");
            fix_schema_node(child, &child_path, target, opts, depth + 1, fixes);
        }
    }
}

fn fix_items_keyword(
    map: &mut Map<String, Value>,
    path: &str,
    target: &str,
    opts: SchemaFixOptions,
    depth: usize,
    fixes: &mut Vec<AppliedFix>,
) {
    let Some(items) = map.get_mut("items") else {
        return;
    };
    match items {
        Value::Object(_) => {
            let child_path = format!("{path}.items");
            fix_schema_node(items, &child_path, target, opts, depth + 1, fixes);
        }
        Value::Array(list) => {
            for (idx, child) in list.iter_mut().enumerate() {
                let child_path = format!("{path}.items[{idx}]");
                fix_schema_node(child, &child_path, target, opts, depth + 1, fixes);
            }
        }
        _ => {}
    }
}
